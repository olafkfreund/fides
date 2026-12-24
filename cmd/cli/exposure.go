package main

import (
	"errors"
	"flag"
	"fmt"
	neturl "net/url"
	"strings"
)

const exposureUsage = "usage: fides exposure [--severity S --kev true|false --fixable true|false --environment UUID --tier T --running true|false --accepted true|false --vuln ID]\n" +
	"       fides exposure coverage\n" +
	"       fides exposure package --purl <purl> [--below <version>]"

func handleExposure(config CLIConfig, args []string) {
	body, err := runExposure(config, args)
	fail(err, "exposure")
	fmt.Println(body)
}

// runExposure sends one exposure query and returns the server's JSON. The server
// validates the values.
func runExposure(config CLIConfig, args []string) (string, error) {
	sub := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	var names []string
	path, send := "/api/v1/exposure", getList
	switch sub {
	case "":
		names = []string{"severity", "kev", "fixable", "environment", "tier", "running", "accepted", "vuln"}
	case "coverage":
		path, send = path+"/coverage", getRequest
	case "package":
		path, send = path+"/packages", getRequest
		names = []string{"purl", "below"}
	default:
		return "", errors.New(exposureUsage)
	}
	cmd := flag.NewFlagSet("exposure "+sub, flag.ExitOnError)
	values := map[string]*string{}
	for _, name := range names {
		values[name] = cmd.String(name, "", "see "+exposureUsage)
	}
	_ = cmd.Parse(args) // ExitOnError
	if cmd.NArg() > 0 || (sub == "package" && *values["purl"] == "") {
		return "", errors.New(exposureUsage)
	}
	q := neturl.Values{}
	for name, value := range values {
		setIf(q, name, *value)
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return send(config, path)
}
