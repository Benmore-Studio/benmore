//go:build !cli

package main

// media_cdn.go - platform-tier user-media storage (v2.7.126).
//
// When the operator sets the platform media block in the platform env file,
// EVERY app's uploads go to a single locked-down S3 bucket and are served from
// an ISOLATED, cookieless CDN origin (cdn.example.com) - never from the
// app's own subdomain. Two trust tiers by key prefix:
//
//   public/<app>/uploads/...   → open, CloudFront-cached, referenced directly.
//   private/<app>/uploads/...  → CloudFront signed-URL required (fail-closed
//                                default behavior). Served only via a flow that
//                                has authorized the request (serve_file → 302
//                                to a short-TTL signed URL).
//
// <app> is the instance: <sub> for prod, <sub>-dev for the dev instance
// (appMediaPrefix). Objects from before the split stay under <sub>.
//
// Falls back to local disk when the platform block is unset, so nothing changes
// for self-hosted / unconfigured deployments.
//
// Env (the platform environment file):
//   BENMORE_PLATFORM_MEDIA_BUCKET        S3 bucket (e.g. my-media-bucket)
//   BENMORE_PLATFORM_MEDIA_REGION        default us-east-1
//   BENMORE_PLATFORM_MEDIA_CDN_DOMAIN    e.g. cdn.example.com
//   BENMORE_PLATFORM_MEDIA_LEGACY_CDN_DOMAINS  earlier CDN domains whose stored
//                                        URLs still resolve (comma-separated
//                                        host names; unset = none)
//   BENMORE_PLATFORM_MEDIA_KEYPAIR_ID    CloudFront public-key id (signing)
//   BENMORE_PLATFORM_MEDIA_PRIVATE_KEY_B64   base64 RSA private key PEM
//   BENMORE_PLATFORM_MEDIA_PRIVATE_KEY   (alt) inline PEM
//   BENMORE_PLATFORM_MEDIA_PRIVATE_KEY_FILE  (alt) path to the PEM
//
// The KEYPAIR_ID and PRIVATE_KEY* values are for whoever signs: the router
// (which signs for hosted tenants through the presign broker), `benmore
// host`, or a self-hosted `benmore serve`. A hosted tenant process never
// loads them; see signPrivateMediaURL.

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"mime"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// PlatformMediaConfig is the resolved deployment-wide media backend (nil = unset).
type PlatformMediaConfig struct {
	Bucket    string
	Region    string
	CDNDomain string
	// LegacyCDNDomains are earlier media CDN domains whose URLs apps still
	// store (files uploaded before the deployment moved its CDN domain; the
	// distribution keeps answering both names). cdnURLForServe answers them
	// under the CURRENT domain. Operator configuration only
	// (platformMediaLegacyCDNDomainsEnv); empty means no host is an alias.
	LegacyCDNDomains []string
	KeyPairID        string
	PrivateKey       *rsa.PrivateKey // for CloudFront signed URLs (private files)
	// S3Key/S3Secret are an OPTIONAL scoped static credential for the upload
	// PUT/DELETE. When set they're used directly; when empty the S3 client
	// falls back to the EC2 instance role via IMDS. On the hardened platform
	// host, non-root processes are firewalled off IMDS (an SSRF guard so an
	// app flow can't steal the instance role), so the per-app upload path -
	// which runs as the non-root benmore-app-<sub> user - MUST use a scoped
	// key here or every PutObject fails 403. The key is least-privilege
	// (PutObject/GetObject/DeleteObject on the media bucket only), so even if
	// it leaked its blast radius is one bucket - far less than the instance
	// role. Tenant flows can't read it (InterpolateEnv ignores os.Getenv).
	S3Key    string
	S3Secret string
}

var (
	platformMedia     *PlatformMediaConfig
	platformMediaOnce sync.Once
)

// getPlatformMedia resolves the platform media config once. Returns nil when
// the bucket/CDN aren't configured (→ callers fall back to local disk).
func getPlatformMedia() *PlatformMediaConfig {
	platformMediaOnce.Do(func() { platformMedia = loadPlatformMediaConfig() })
	return platformMedia
}

// loadPlatformMediaConfig reads the media block from the process environment.
func loadPlatformMediaConfig() *PlatformMediaConfig {
	bucket := strings.TrimSpace(os.Getenv("BENMORE_PLATFORM_MEDIA_BUCKET"))
	cdn := strings.TrimSpace(os.Getenv("BENMORE_PLATFORM_MEDIA_CDN_DOMAIN"))
	if bucket == "" || cdn == "" {
		return nil // not configured
	}
	cfg := &PlatformMediaConfig{
		Bucket:    bucket,
		Region:    strings.TrimSpace(os.Getenv("BENMORE_PLATFORM_MEDIA_REGION")),
		CDNDomain: strings.TrimPrefix(strings.TrimPrefix(cdn, "https://"), "http://"),
		S3Key:     strings.TrimSpace(os.Getenv("BENMORE_PLATFORM_MEDIA_S3_KEY")),
		S3Secret:  strings.TrimSpace(os.Getenv("BENMORE_PLATFORM_MEDIA_S3_SECRET")),
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	cfg.LegacyCDNDomains = parseLegacyMediaHosts(os.Getenv(platformMediaLegacyCDNDomainsEnv), cfg.CDNDomain)
	// A hosted tenant process signs through the router's presign broker and
	// never loads the deployment-wide CloudFront key, even if its environment
	// still carries one (a tenant.env written before signing moved to the
	// router). Tenant code can then sign nothing the router would refuse.
	if hostedTenantProcess() {
		return cfg
	}
	cfg.KeyPairID = strings.TrimSpace(os.Getenv("BENMORE_PLATFORM_MEDIA_KEYPAIR_ID"))
	// Private signing key - preferred form is base64-encoded PEM in the env
	// var itself (single-line, no filesystem read). Falls back to inline PEM,
	// then a file path.
	pemStr := ""
	if b64 := strings.TrimSpace(os.Getenv("BENMORE_PLATFORM_MEDIA_PRIVATE_KEY_B64")); b64 != "" {
		if dec, err := base64.StdEncoding.DecodeString(b64); err == nil {
			pemStr = string(dec)
		}
	}
	if pemStr == "" {
		pemStr = os.Getenv("BENMORE_PLATFORM_MEDIA_PRIVATE_KEY")
	}
	if pemStr == "" {
		if p := strings.TrimSpace(os.Getenv("BENMORE_PLATFORM_MEDIA_PRIVATE_KEY_FILE")); p != "" {
			if b, err := os.ReadFile(p); err == nil {
				pemStr = string(b)
			}
		}
	}
	if pemStr != "" {
		if k, err := parseRSAPrivateKey([]byte(pemStr)); err == nil {
			cfg.PrivateKey = k
		}
	}
	return cfg
}

// canSign reports whether this process holds the CloudFront signing key.
func (c *PlatformMediaConfig) canSign() bool {
	return c != nil && c.PrivateKey != nil && c.KeyPairID != ""
}

// appMediaInstance is the instance subdomain an app process serves: the
// basename of its dir (<sub> for prod, <sub>-dev for the dev instance).
func appMediaInstance(app *App) string {
	if app == nil {
		return ""
	}
	return filepath.Base(strings.TrimRight(app.Dir, "/"))
}

// appMediaPrefix is the instance's own key namespace under the bucket: its
// subdomain, sanitized - <sub> for prod and <sub>-dev for the dev instance.
// Everything an instance writes or deletes is under it, and a logical
// uploads/... path resolves to it.
//
// Dev and prod used to share <sub>, so a dev instance's delete_upload and
// serve_file acted on production's objects (refresh-dev --with-data copies
// rows that reference them). A dev instance still READS the shared prefix
// (appMediaReadPrefixes): its own uploads from before the split and the
// production references copied into it stay servable.
func appMediaPrefix(app *App) string {
	if app == nil {
		return "_unknown"
	}
	return mediaPrefixForSubdomain(appMediaInstance(app))
}

// appMediaReadPrefixes are the prefixes whose objects this instance may
// serve and sign: its own and, for a dev instance, the logical app's shared
// prefix (read only - privateUploadPath and the broker keep writes and
// deletes on the instance's own). The router's presign broker grants the
// same set to a request proven to come from the dev instance
// (presignCallerScope).
func appMediaReadPrefixes(app *App) []string {
	own := appMediaPrefix(app)
	if instance := appMediaInstance(app); IsDevSubdomain(instance) {
		if shared := mediaPrefixForSubdomain(LogicalSubdomain(instance)); shared != own && shared != "_unknown" {
			return []string{own, shared}
		}
	}
	return []string{own}
}

// mediaPrefixForSubdomain maps an instance subdomain to its media key prefix
// (the dev instance keeps its -dev suffix). App deletion purges both of a
// logical app's prefixes by the same rule (app_delete_media.go).
func mediaPrefixForSubdomain(base string) string {
	base = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		default:
			return '-'
		}
	}, base)
	if base == "" {
		return "_unknown"
	}
	return base
}

// isPrivateUploadPath reports whether a logical upload path is private-tier.
// The kind=private convention lands files at uploads/private/...
func isPrivateUploadPath(p string) bool {
	p = strings.TrimPrefix(p, "/")
	return strings.HasPrefix(p, "uploads/private/") || strings.Contains(p, "/private/")
}

// uploadContentMeta derives the S3 object Content-Type + Content-Disposition.
// Safe media renders inline; active/unknown content is force-downloaded
// (defense-in-depth on top of the upload-time MIME block + the CDN CSP).
func uploadContentMeta(ext, sniffed, downloadName string) (contentType, disposition string) {
	contentType = mime.TypeByExtension("." + ext)
	if contentType == "" && strings.EqualFold(ext, "docx") {
		contentType = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	}
	if contentType == "" {
		contentType = sniffed
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	switch strings.ToLower(ext) {
	case "jpg", "jpeg", "png", "gif", "webp", "avif", "ico",
		"mp4", "webm", "mov", "m4a", "mp3", "wav", "ogg",
		"pdf", "txt", "csv", "json":
		disposition = "" // inline OK
	default:
		if downloadName == "" {
			downloadName = "download." + ext
		}
		disposition = fmt.Sprintf("attachment; filename=%q", downloadName)
	}
	return
}

// CDNStorage is the platform media backend: PUTs to S3 under a per-app,
// per-visibility key prefix and returns the CloudFront URL.
type CDNStorage struct {
	s3        *S3Storage
	Prefix    string // per-instance namespace (appMediaPrefix)
	CDNDomain string
	// Instance is the instance subdomain the presign broker is asked to
	// verify (presign_instance.go); empty sends no instance proof.
	Instance string
}

func newCDNStorage(app *App) *CDNStorage {
	cfg := getPlatformMedia()
	if cfg == nil {
		return nil
	}
	return &CDNStorage{
		// Key/Secret are the scoped static credential when configured; empty
		// → S3Storage.resolveCreds falls back to IMDS (off-platform / dev).
		s3:        &S3Storage{Bucket: cfg.Bucket, Region: cfg.Region, Key: cfg.S3Key, Secret: cfg.S3Secret},
		Prefix:    appMediaPrefix(app),
		CDNDomain: cfg.CDNDomain,
		Instance:  appMediaInstance(app),
	}
}

// cdnKeyFor maps a logical upload path (uploads/...) to the bucket key
// <visibility>/<app>/<path>.
func (c *CDNStorage) cdnKeyFor(path string) string {
	vis := "public"
	if isPrivateUploadPath(path) {
		vis = "private"
	}
	return vis + "/" + c.Prefix + "/" + strings.TrimPrefix(path, "/")
}

func (c *CDNStorage) Save(path string, data io.Reader) (string, error) {
	return c.SaveWithMeta(path, data, "", "")
}

// SaveWithMeta PUTs the object with Content-Type/Content-Disposition and
// returns the CloudFront URL. For private objects the returned URL is
// UNSIGNED (fetching it directly is 403 by the fail-closed default behavior);
// serve_file mints a signed URL at access time.
func (c *CDNStorage) SaveWithMeta(path string, data io.Reader, contentType, disposition string) (string, error) {
	// Per-app processes hold no durable AWS key (the scoped media key is in
	// the router only) and are firewalled off IMDS, so they upload through the
	// presign broker. The router / dev / off-platform (which DO have a static
	// key or reachable IMDS) sign directly. See presign_broker.go.
	if sock, ok := c.brokerSocket(); ok {
		return c.saveViaBroker(sock, path, data, contentType, disposition)
	}
	key := c.cdnKeyFor(path)
	if _, err := c.s3.SaveWithMeta(key, data, contentType, disposition); err != nil {
		return "", err
	}
	return "https://" + c.CDNDomain + "/" + key, nil
}

// brokerSocket is the router's broker socket when this process stores
// through it: it holds no media key of its own and the socket is there.
func (c *CDNStorage) brokerSocket() (sock string, ok bool) {
	if c.s3.Key != "" {
		return "", false
	}
	sock = presignBrokerSocketPath()
	return sock, brokerSocketReachable(sock)
}

func (c *CDNStorage) Delete(path string) error {
	if c.s3.Key == "" {
		if sock := presignBrokerSocketPath(); brokerSocketReachable(sock) {
			return c.deleteViaBroker(sock, path)
		}
		return fmt.Errorf("delete upload: broker unavailable")
	}
	return c.s3.Delete(c.cdnKeyFor(path))
}

// cdnURLForServe resolves a serve_file path to a CloudFront URL under the
// platform media CDN. Accepts either a full CDN URL (the form uploads store)
// or a logical uploads/ path. Returns the UNSIGNED url, whether it's private
// (→ caller signs), and ok=false if it isn't a CDN-servable media path.
func cdnURLForServe(app *App, raw string, cfg *PlatformMediaConfig) (url string, isPrivate bool, ok bool) {
	prefix := "https://" + cfg.CDNDomain + "/"
	raw = currentCDNSpelling(raw, prefix, cfg.LegacyCDNDomains)
	if strings.HasPrefix(raw, prefix) {
		clean := raw
		if i := strings.IndexByte(clean, '?'); i >= 0 {
			clean = clean[:i] // drop any existing query
		}
		key := strings.TrimPrefix(clean, prefix)
		// TENANT CLAMP: the signing key is deployment-wide, so a flow could
		// otherwise hand serve_file another app's CDN URL and get it
		// signed (→ caller 404s). The router's broker applies the same rule.
		// A dev instance may also serve the shared (prod) prefix, read only.
		for _, p := range appMediaReadPrefixes(app) {
			if vis, ok := mediaKeyVisibility(key, p); ok {
				return clean, vis == "private", true
			}
		}
		return "", false, false
	}
	p := strings.TrimPrefix(raw, "/")
	if strings.HasPrefix(p, "uploads/") && !cdnKeyUnsafe(p) {
		c := newCDNStorage(app)
		if c == nil {
			return "", false, false
		}
		key := c.cdnKeyFor(p)
		return prefix + key, strings.HasPrefix(key, "private/"), true
	}
	return "", false, false
}

// platformMediaLegacyCDNDomainsEnv names the earlier media CDN domains of this
// deployment, comma-separated host names (PlatformMediaConfig.LegacyCDNDomains).
// The framework knows no domain of its own: with the key unset no host is an
// alias. A BENMORE_PLATFORM_ key, so an app cannot set it (tenantReservedEnvKey);
// tenant units receive it through scripts/tenant-env.py.
const platformMediaLegacyCDNDomainsEnv = "BENMORE_PLATFORM_MEDIA_LEGACY_CDN_DOMAINS"

// parseLegacyMediaHosts reads the legacy host list. An entry is a bare host
// name (a leading https:// and a trailing slash are dropped); anything else -
// a port, a path, userinfo, a wildcard - is refused with a log line and
// aliases nothing, and the current domain is never its own alias.
func parseLegacyMediaHosts(value, current string) []string {
	var hosts []string
	for _, entry := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' }) {
		host := strings.TrimSuffix(strings.TrimPrefix(entry, "https://"), "/")
		if !legacyMediaHostName(host) {
			log.Printf("  WARN: media: %s entry %q is not a host name; ignored", platformMediaLegacyCDNDomainsEnv, entry)
			continue
		}
		if host == current {
			continue
		}
		hosts = append(hosts, host)
	}
	return hosts
}

// legacyMediaHostName accepts a DNS host name and nothing a URL could carry
// beside one (no port, path, userinfo, query or wildcard).
func legacyMediaHostName(host string) bool {
	if host == "" || len(host) > 253 || host[0] == '.' || host[0] == '-' || host[len(host)-1] == '.' || host[len(host)-1] == '-' {
		return false
	}
	for _, c := range host {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '-' {
			return false
		}
	}
	return !strings.Contains(host, "..")
}

// currentCDNSpelling rewrites a URL on one of the deployment's legacy media
// hosts to the same key under prefix (https://<current CDN>/); anything else is
// returned as given. Only the host changes: the tenant clamp and key rules
// still run on the rewritten key, so every comparison and signature sees one
// spelling per key.
func currentCDNSpelling(raw, prefix string, legacy []string) string {
	for _, h := range legacy {
		if key, ok := strings.CutPrefix(raw, "https://"+h+"/"); ok && "https://"+h+"/" != prefix {
			return prefix + key
		}
	}
	return raw
}

// mediaKeyVisibility is the one containment rule for a bucket key
// <visibility>/<app prefix>/<rest>: the app segment must be exactly prefix,
// the tier public or private, and the rest free of traversal and encoding so
// the key can never normalize into another app's prefix downstream. Used by
// the app process (cdnURLForServe) and by the router's broker before signing.
func mediaKeyVisibility(key, prefix string) (visibility string, ok bool) {
	parts := strings.SplitN(key, "/", 3)
	if prefix == "" || len(parts) < 3 || parts[1] != prefix || (parts[0] != "public" && parts[0] != "private") || parts[2] == "" || cdnKeyUnsafe(key) {
		return "", false
	}
	return parts[0], true
}

// ─── CloudFront signed URLs (private files) ──────────────────────────────

// signPrivateMediaURL returns a CloudFront signed URL, valid for ttl, for the
// unsigned https://<cdn>/private/<app prefix>/... URL that cdnURLForServe
// resolved for app.
//
// Whenever the presign broker socket is reachable the router signs it: the
// app sends the object key, requested lifetime and its instance proof, the
// router checks the key against the prefixes that instance of the
// connecting uid's app may read, caps the lifetime and signs with the key
// only it holds. A broker refusal is final. A hosted tenant process
// (hostedTenantProcess) never signs locally and fails closed when the broker
// is unreachable. Self-hosted `benmore serve` and single-process `benmore
// host` have no broker and sign with the key in their own environment.
func signPrivateMediaURL(app *App, cfg *PlatformMediaConfig, cdnURL string, ttl time.Duration) (string, error) {
	if cfg == nil {
		return "", fmt.Errorf("media: platform media CDN not configured")
	}
	key, found := strings.CutPrefix(cdnURL, "https://"+cfg.CDNDomain+"/")
	if !found {
		return "", fmt.Errorf("media: %q is not a media CDN URL", cdnURL)
	}
	if sock := presignBrokerSocketPath(); brokerSocketReachable(sock) {
		resp, err := requestPresignBroker(sock, presignReq{
			Operation: "sign",
			Prefix:    appMediaPrefix(app),
			Path:      key,
			ExpiresIn: int64(ttl / time.Second),
		}, appMediaInstance(app))
		if err != nil {
			return "", fmt.Errorf("media: sign private URL: %w", err)
		}
		return resp.URL, nil
	}
	if hostedTenantProcess() {
		return "", fmt.Errorf("media: sign private URL: the platform media signer (presign broker) is unreachable; hosted apps never sign locally")
	}
	return signCloudFrontURL(cdnURL, time.Now().Add(ttl).Unix(), cfg.KeyPairID, cfg.PrivateKey)
}

// parseRSAPrivateKey parses a PEM RSA private key (PKCS1 or PKCS8).
func parseRSAPrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("media: no PEM block in private key")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("media: parse private key: %w", err)
	}
	rk, ok := keyAny.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("media: private key is not RSA")
	}
	return rk, nil
}

// cfBase64 is CloudFront's URL-safe base64 (+ → -, = → _, / → ~).
func cfBase64(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)
	return strings.NewReplacer("+", "-", "=", "_", "/", "~").Replace(s)
}

// signCloudFrontURL builds a CloudFront canned-policy signed URL (RSA-SHA1)
// valid until `expires` (unix seconds). resourceURL is the full https URL.
//
// SECURITY CONSTRAINT: the RSA-SHA1 signature here is NOT a free choice - it is
// the only algorithm AWS CloudFront accepts for signed URLs/cookies, so it
// cannot be upgraded to SHA-256 without CloudFront rejecting the signature.
// Because the digest can't be strengthened, the mitigation is to keep `expires`
// SHORT: a leaked signed URL is a replayable bearer credential until it expires,
// so the caller (RegisterSignedURLRoutes) clamps the TTL to oauthMaxSignedURLTTL
// rather than the prior 24h, and the presign broker enforces the same cap
// (mediaSignMaxTTL) on every tenant request. Keep that cap tight; do not
// widen the window to compensate for the weak-by-mandate signing alg.
func signCloudFrontURL(resourceURL string, expires int64, keyPairID string, priv *rsa.PrivateKey) (string, error) {
	if priv == nil || keyPairID == "" {
		return "", fmt.Errorf("media: CloudFront signing not configured (key pair id / private key missing)")
	}
	// The resource is formatted into policy JSON. A quote, backslash or
	// control character could close the string and turn the signed bytes
	// into a different (custom) policy, e.g. one naming another app's prefix.
	for i := 0; i < len(resourceURL); i++ {
		if c := resourceURL[i]; c == '"' || c == '\\' || c < 0x20 || c == 0x7f {
			return "", fmt.Errorf("media: refusing to sign a resource containing %q", c)
		}
	}
	policy := fmt.Sprintf(`{"Statement":[{"Resource":"%s","Condition":{"DateLessThan":{"AWS:EpochTime":%d}}}]}`, resourceURL, expires)
	sum := sha1.Sum([]byte(policy))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA1, sum[:])
	if err != nil {
		return "", fmt.Errorf("media: sign cloudfront url: %w", err)
	}
	sep := "?"
	if strings.Contains(resourceURL, "?") {
		sep = "&"
	}
	return fmt.Sprintf("%s%sExpires=%d&Signature=%s&Key-Pair-Id=%s",
		resourceURL, sep, expires, cfBase64(sig), keyPairID), nil
}

// cdnKeyUnsafe rejects key material that a CDN or origin could normalize
// into a different object: dot segments, percent-encoding and backslashes.
func cdnKeyUnsafe(k string) bool {
	return strings.Contains(k, "..") || strings.ContainsAny(k, "%\\") || strings.Contains(k, "//")
}
