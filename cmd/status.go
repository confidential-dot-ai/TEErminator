package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/confidential-dot-ai/TEErminator/internal/proxy"
	"github.com/spf13/cobra"
)

func newStatusCmd() *cobra.Command {
	var timeout time.Duration
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "status",
		Short: "Check the live trust status of all configured remotes",
		Long: `Check the live trust status of all configured remotes.

Each remote is verified right now, with the same trust construction the proxy
forwards over: remotes with --mode attest-lb run the full attest-lb
verification (Verified / Partial / Failed, with the measurement, workload name,
trust mode, route digest and route check printed below the table), remotes without an attestation mode are
probed for reachability (Untrusted / Failed), and remotes whose mode the proxy
cannot enforce yet are reported Failed. The results are persisted, so
'remote ls' shows the last checked status. The command exits non-zero when
any remote is Failed, or Partial without --allow-partial (the proxy refuses to
forward to it).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load()
			if err != nil {
				return fmt.Errorf("loading config: %w", err)
			}
			out := cmd.OutOrStdout()
			if len(cfg.Remotes) == 0 {
				if asJSON {
					return printStatusJSON(out, nil, nil)
				}
				fmt.Fprintln(out, "No remotes configured.")
				return nil
			}

			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			results := checkAllRemotes(ctx, cfg)

			if asJSON {
				err = printStatusJSON(out, cfg.Remotes, results)
			} else {
				err = printStatusTable(out, cfg.Remotes, results)
			}
			if err != nil {
				return err
			}

			for i := range cfg.Remotes {
				cfg.Remotes[i].Status = results[i].Status
			}
			if err := cfg.Save(); err != nil {
				return fmt.Errorf("saving checked statuses: %w", err)
			}

			if err := unusableRemotesError(cfg.Remotes, results); err != nil {
				cmd.SilenceUsage = true
				return err
			}
			return nil
		},
	}

	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Second, "overall timeout for the checks (they run concurrently)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the results as a JSON array, one object per remote, instead of the table")
	return cmd
}

func checkAllRemotes(ctx context.Context, cfg *config.Config) []proxy.CheckResult {
	results := make([]proxy.CheckResult, len(cfg.Remotes))
	var wg sync.WaitGroup
	for i := range cfg.Remotes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = proxy.CheckRemote(ctx, cfg.Remotes[i], cfg.Certs)
		}()
	}
	wg.Wait()
	return results
}

// unusableRemotesError counts the remotes the proxy refuses to forward to.
func unusableRemotesError(remotes []config.Remote, results []proxy.CheckResult) error {
	failed, refused := 0, 0
	for i, r := range results {
		switch {
		case r.Status == config.StatusFailed:
			failed++
		case r.Status == config.StatusPartial && !remotes[i].AllowPartial:
			refused++
		}
	}
	if failed+refused > 0 {
		return fmt.Errorf("%d of %d remotes Failed, %d Partial without --allow-partial", failed, len(results), refused)
	}
	return nil
}

func modeName(r config.Remote) string {
	if r.Mode == config.AttestNone {
		return "None"
	}
	return string(r.Mode)
}

func printStatusTable(out io.Writer, remotes []config.Remote, results []proxy.CheckResult) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "Local\tRemote\tAuth\tMode\tStatus")
	for i, r := range remotes {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", r.Local, r.PrintableURL(), r.Auth, modeName(r), results[i].Status)
	}
	if err := w.Flush(); err != nil {
		return err
	}

	details := false
	for i, r := range remotes {
		if results[i].Detail == "" {
			continue
		}
		if !details {
			fmt.Fprintln(out)
			details = true
		}
		fmt.Fprintf(out, "%s: %s\n", r.Local, results[i].Detail)
	}
	return nil
}

type checkedRemote struct {
	Local  string             `json:"local"`
	Remote string             `json:"remote"`
	Mode   string             `json:"mode"`
	Status config.TrustStatus `json:"status"`
	Detail string             `json:"detail"`
}

func printStatusJSON(out io.Writer, remotes []config.Remote, results []proxy.CheckResult) error {
	checked := make([]checkedRemote, len(remotes))
	for i, r := range remotes {
		checked[i] = checkedRemote{
			Local:  r.Local,
			Remote: r.PrintableURL(),
			Mode:   modeName(r),
			Status: results[i].Status,
			Detail: results[i].Detail,
		}
	}
	return json.NewEncoder(out).Encode(checked)
}
