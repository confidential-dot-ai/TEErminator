package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// INVARIANT: pins carry only these config keys; TestEveryRemoteKeyIsPinnedOrWithheld classifies new ones.
var pinKeys = []string{
	"server_name", "measurements", "workload_name", "allowlist_path", "image_manifest_path",
	"expected_rtmr3", "min_tcb", "tdx_tcb_status", "route_digests", "route_operator_keys",
	"route_floor", "operator_pubkey_path", "rtmrs", "init_data_digest", "sandbox_id",
	"component_set", "pinned_policies", "sigstore_trusted_root", "trust_operator",
	"trust_operator_keys", "ta_images", "operator_keys", "allow_partial", "allowed_hosts",
	"allowed_origins", "static_allowlist",
}

type remoteList struct {
	Remotes    []listedRemote `json:"remotes"`
	TrustedCAs []trustedCA    `json:"trusted_cas"`
}

type listedRemote struct {
	Local      string             `json:"local"`
	Remote     string             `json:"remote"`
	Mode       string             `json:"mode"`
	TokenSet   bool               `json:"token_set"`
	LastStatus config.TrustStatus `json:"last_status"`
	Pins       map[string]any     `json:"pins"`
}

type trustedCA struct {
	Fingerprint string `json:"fingerprint"`
}

func listRemotes(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, remoteList, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, remoteList{}, fmt.Errorf("loading config: %w", err)
	}
	remotes, err := listedRemotes(cfg.Remotes)
	if err != nil {
		return nil, remoteList{}, err
	}
	return nil, remoteList{Remotes: remotes, TrustedCAs: trustedCAs(cfg.Certs)}, nil
}

func listedRemotes(remotes []config.Remote) ([]listedRemote, error) {
	listed := make([]listedRemote, len(remotes))
	for i, r := range remotes {
		pins, err := pinsOf(r)
		if err != nil {
			return nil, fmt.Errorf("remote %s: %w", r.Local, err)
		}
		listed[i] = listedRemote{
			Local:      r.Local,
			Remote:     reducedURL(r.Remote),
			Mode:       string(r.Mode),
			TokenSet:   r.Token != "",
			LastStatus: r.Status,
			Pins:       pins,
		}
	}
	return listed, nil
}

// pinsOf picks the pinKeys out of r as the config file spells them.
func pinsOf(r config.Remote) (map[string]any, error) {
	stored, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	var fields map[string]any
	if err := json.Unmarshal(stored, &fields); err != nil {
		return nil, err
	}
	pins := make(map[string]any)
	for _, key := range pinKeys {
		if value, set := fields[key]; set {
			pins[key] = value
		}
	}
	return pins, nil
}

func trustedCAs(certs []config.Cert) []trustedCA {
	cas := make([]trustedCA, len(certs))
	for i, c := range certs {
		cas[i] = trustedCA{Fingerprint: c.Fingerprint}
	}
	return cas
}

// reducedURL is raw with only its scheme, host and path, or "" when raw does not parse.
func reducedURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}
