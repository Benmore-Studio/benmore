// Server only. The link carries the token; the table keeps its hash, so
// nobody who reads the table can accept an invitation.
export function mint() {
  const token = crypto.randomHex(32);
  return { token, hash: crypto.sha256(token) };
}

export function hash(args) {
  return { hash: crypto.sha256(String(args.token)) };
}
