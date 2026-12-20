//go:build !cli

package main

// AppContext is a single-shot dump of everything an LLM needs to understand and modify an app.
type AppContext struct {
	AppDir     string            `json:"app_dir"`
	Schema     []TableContext    `json:"schema"`
	Routes     []RouteContext    `json:"routes"`
	API        []string          `json:"api_endpoints"`
	Hooks      map[string]int    `json:"hooks"`
	Flows      []string          `json:"flows"`
	EnvVars    []string          `json:"env_vars"`
	Design     map[string]string `json:"design"`
	Auth       AuthContext       `json:"auth"`
	Components []string          `json:"available_components"`
	Pipes      []string          `json:"available_pipes"`
	Files      []FileContext     `json:"files"`
	Issues     []string          `json:"issues"`
}

type TableContext struct {
	Name        string   `json:"name"`
	Columns     []string `json:"columns"`
	RowCount    int64    `json:"rows"`
	ForeignKeys []string `json:"foreign_keys,omitempty"`
}

type RouteContext struct {
	Path     string   `json:"path"`
	File     string   `json:"file"`
	Auth     string   `json:"auth"`
	Role     string   `json:"role,omitempty"`
	Title    string   `json:"title,omitempty"`
	Type     string   `json:"type,omitempty"`
	Features []string `json:"features,omitempty"`
}

type AuthContext struct {
	Enabled   bool     `json:"enabled"`
	OAuth     []string `json:"oauth_providers,omitempty"`
	UserCount int64    `json:"user_count"`
	HasAdmin  bool     `json:"has_admin"`
}

type FileContext struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Lines int    `json:"lines"`
}
