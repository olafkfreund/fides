package main

import (
	"errors"
	"flag"
	"fmt"
	"net/http"
	neturl "net/url"
	"strings"
)

const exposureUsage = "usage: fides exposure [--severity S --kev true|false --fixable true|false --environment UUID --tier T --running true|false --accepted true|false --vuln ID --sla breached]\n" +
	"       fides exposure coverage\n" +
	"       fides exposure package --purl <purl> [--below <version>]\n" +
	"       fides exposure slas\n" +
	"       fides exposure slas set --critical DAYS --high DAYS --medium DAYS --low DAYS (0 = no SLA)"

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
		names = []string{"severity", "kev", "fixable", "environment", "tier", "running", "accepted", "vuln", "sla"}
	case "coverage":
		path, send = path+"/coverage", getRequest
	case "package":
		path, send = path+"/packages", getRequest
		names = []string{"purl", "below"}
	case "slas":
		return runExposureSLAs(config, args)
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

// runExposureSLAs reads the remediation days, or replaces all four with "set".
func runExposureSLAs(config CLIConfig, args []string) (string, error) {
	const path = "/api/v1/exposure/slas"
	if len(args) == 0 {
		return getRequest(config, path)
	}
	if args[0] != "set" {
		return "", errors.New(exposureUsage)
	}
	cmd := flag.NewFlagSet("exposure slas set", flag.ExitOnError)
	values := map[string]*int{}
	for _, name := range []string{"critical", "high", "medium", "low"} {
		values[name] = cmd.Int(name, 0, "days, 0 for no SLA")
	}
	_ = cmd.Parse(args[1:]) // ExitOnError
	given := 0
	cmd.Visit(func(*flag.Flag) { given++ })
	if cmd.NArg() > 0 || given != len(values) {
		return "", errors.New(exposureUsage)
	}
	body := map[string]*int{}
	for name, days := range values {
		if *days == 0 {
			days = nil
		}
		body[name+"_days"] = days
	}
	return jsonRequest(config, http.MethodPut, path, body)
}
