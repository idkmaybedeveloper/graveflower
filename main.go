package main

import (
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/urfave/cli/v2"
)

func main() {
	app := &cli.App{
		Name:  "graveflower",
		Usage: "sign and send quasar backend requests via the device keymaster",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "socket", Usage: "keymaster socket path (default /dev/keymaster_svc)"},
			&cli.StringFlag{Name: "base-url", Value: defaultBaseURL, Usage: "backend base url"},
			&cli.StringFlag{Name: "dns", Value: defaultDNS, Usage: "dn server to resolve the backend through"},
			&cli.BoolFlag{Name: "insecure", Usage: "skip tls certs verification"},
		},
		Commands: []*cli.Command{
			cmdProbe(),
			cmdExport(),
			cmdSign(),
			cmdEndpoint("recovery", "check_sys_recovery_updates", recoveryQuery),
			cmdEndpoint("check", "check_updates", checkQuery),
			cmdEndpoint("usbpass", "get_usb_password", usbpassQuery),
			cmdGet(),
		},
	}
	if err := app.Run(os.Args); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

type requestContext struct {
	km      *KeyMaster
	client  *http.Client
	baseURL string
	st      StationValues
	fw      string
	loc     string
	wifi    string
	chip    string
}

func requestContextFrom(c *cli.Context) requestContext {
	st := GatherStationValues()
	if v := c.String("socket"); v != "" {
		st.SocketPath = v
	}
	if v := c.String("device-id"); v != "" {
		st.DeviceID = v
	}
	if v := c.String("platform"); v != "" {
		st.Platform = v
	}
	if v := c.String("version"); v != "" {
		st.Version = v
	}
	fw := st.Version
	if v := c.String("firmware"); v != "" {
		fw = v
	}
	loc := st.Locale
	if v := c.String("locale"); v != "" {
		loc = v
	}
	return requestContext{
		km:      &KeyMaster{SocketPath: st.SocketPath},
		client:  newHTTPClient(c.String("dns"), c.Bool("insecure")),
		baseURL: c.String("base-url"),
		st:      st,
		fw:      fw,
		loc:     loc,
		wifi:    c.String("wifi-model"),
		chip:    c.String("chip-id"),
	}
}

func paramFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{Name: "device-id", Usage: "device_id override"},
		&cli.StringFlag{Name: "platform", Usage: "platform override"},
		&cli.StringFlag{Name: "version", Usage: "version override"},
		&cli.StringFlag{Name: "firmware", Usage: "firmware_version override"},
		&cli.StringFlag{Name: "locale", Usage: "locale override"},
		&cli.StringFlag{Name: "wifi-model", Value: "Amlogic", Usage: "wifi_model override"},
		&cli.StringFlag{Name: "chip-id", Usage: "chip_id override"},
	}
}

func cmdProbe() *cli.Command {
	return &cli.Command{
		Name:  "probe",
		Usage: "show values gathered from this device",
		Flags: paramFlags(),
		Action: func(c *cli.Context) error {
			rc := requestContextFrom(c)
			fmt.Printf("socket:     %s\n", rc.st.SocketPath)
			fmt.Printf("device_id:  %s\n", rc.st.DeviceID)
			fmt.Printf("platform:   %s\n", rc.st.Platform)
			fmt.Printf("version:    %s\n", rc.st.Version)
			fmt.Printf("locale:     %s\n", rc.st.Locale)
			fmt.Printf("wifi_model: %s\n", rc.wifi)
			if _, err := rc.km.Sign([]byte("probe")); err != nil {
				return fmt.Errorf("keymaster: %w", err)
			}
			fmt.Println("keymaster:  OK")
			return nil
		},
	}
}

func cmdExport() *cli.Command {
	return &cli.Command{
		Name:  "export",
		Usage: "print the keymaster public key",
		Action: func(c *cli.Context) error {
			rc := requestContextFrom(c)
			der, err := rc.km.ExportPublicKey()
			if err != nil {
				return err
			}
			return pem.Encode(os.Stdout, &pem.Block{Type: "PUBLIC KEY", Bytes: der})
		},
	}
}

func cmdSign() *cli.Command {
	return &cli.Command{
		Name:      "sign",
		Usage:     "sign an arbitrary query string and print the signature headers",
		ArgsUsage: "<query>",
		Action: func(c *cli.Context) error {
			if c.NArg() < 1 {
				return fmt.Errorf("usage: graveflower sign <query>")
			}
			rc := requestContextFrom(c)
			sig, err := rc.km.Sign([]byte(c.Args().First()))
			if err != nil {
				return err
			}
			h := signatureHeaders(sig)
			for _, name := range []string{headerVersion, headerCryptography, headerSignature} {
				fmt.Printf("%s: %s\n", name, h[name])
			}
			return nil
		},
	}
}

func cmdEndpoint(name, endpoint string, query func(requestContext) string) *cli.Command {
	return &cli.Command{
		Name:  name,
		Usage: endpoint,
		Flags: paramFlags(),
		Action: func(c *cli.Context) error {
			rc := requestContextFrom(c)
			return doSend(rc, endpoint, query(rc))
		},
	}
}

func cmdGet() *cli.Command {
	return &cli.Command{
		Name:      "get",
		Usage:     "arbitrary signed get to <endpoint>",
		ArgsUsage: "<endpoint> [query]",
		Flags:     paramFlags(),
		Action: func(c *cli.Context) error {
			if c.NArg() < 1 {
				return fmt.Errorf("usage: graveflower get <endpoint> [query]")
			}
			rc := requestContextFrom(c)
			endpoint := strings.TrimPrefix(c.Args().First(), "/")
			q := strings.Join(c.Args().Slice()[1:], "&")
			return doSend(rc, endpoint, q)
		},
	}
}

type kv struct{ k, v string }

func buildQuery(items []kv) string {
	var parts []string
	for _, it := range items {
		if it.v == "" {
			continue
		}
		parts = append(parts, url.QueryEscape(it.k)+"="+url.QueryEscape(it.v))
	}
	return strings.Join(parts, "&")
}

// check_sys_recovery_updates query from RecoveryUpdater::requestUpdate
func recoveryQuery(rc requestContext) string {
	return buildQuery([]kv{
		{"device_id", rc.st.DeviceID},
		{"platform", rc.st.Platform},
		{"version", rc.st.Version},
		{"firmware_version", rc.fw},
		{"locale", rc.loc},
		{"wifi_model", rc.wifi},
	})
}

// check_updates query from Updater::checkUpdates
func checkQuery(rc requestContext) string {
	return buildQuery([]kv{
		{"device_id", rc.st.DeviceID},
		{"version", rc.st.Version},
		{"platform", rc.st.Platform},
		{"redirects", "true"},
		{"locale", rc.loc},
		{"wifi_model", rc.wifi},
	})
}

// get_usb_password query from UsbPasswordManager
func usbpassQuery(rc requestContext) string {
	// chip_id must be present even when empty, otherwise the backend returns 502
	chip := rc.chip
	if chip == "" {
		chip = rc.st.ChipID
	}
	return buildQuery([]kv{
		{"device_id", rc.st.DeviceID},
		{"platform", rc.st.Platform},
	}) + "&chip_id=" + url.QueryEscape(chip)
}
