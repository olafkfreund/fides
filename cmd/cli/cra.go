package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
)

func handleCRA(config CLIConfig, args []string) {
	if len(args) == 0 {
		fail(fmt.Errorf("expected list, get, create, correct, export, submit, or candidates"), "CRA cases")
	}
	if args[0] == "candidates" {
		handleCRACandidates(config, args[1:])
		return
	}
	cmd := flag.NewFlagSet("cra "+args[0], flag.ExitOnError)
	method, path := http.MethodGet, "/api/v1/cra/cases"
	var caseID, file *string
	switch args[0] {
	case "list":
	case "get", "correct", "export", "submit":
		caseID = cmd.String("case", "", "CRA case UUID")
	case "create":
	default:
		fail(fmt.Errorf("unknown subcommand %q", args[0]), "CRA cases")
	}
	switch args[0] {
	case "create", "export", "submit":
		method = http.MethodPost
	case "correct":
		method = http.MethodPatch
	}
	if method != http.MethodGet {
		file = cmd.String("file", "", "path to the JSON request")
	}
	cmd.Parse(args[1:])
	if cmd.NArg() != 0 {
		fail(fmt.Errorf("unexpected positional arguments"), "CRA cases")
	}
	if caseID != nil {
		id, err := uuid.Parse(*caseID)
		fail(err, "--case must be a valid UUID")
		path += "/" + id.String()
	}
	switch args[0] {
	case "export":
		path += "/exports"
	case "submit":
		path += "/submissions"
	}

	var body string
	var err error
	if file == nil {
		if args[0] == "list" {
			body, err = getList(config, path)
		} else {
			body, err = getRequest(config, path)
		}
	} else {
		if *file == "" {
			fail(fmt.Errorf("--file is required"), "CRA cases")
		}
		payload, readErr := os.ReadFile(*file) // #nosec G304 G703 -- the operator explicitly supplies the CLI request file.
		fail(readErr, "read CRA request")
		body, err = jsonRequest(config, method, path, json.RawMessage(payload))
	}
	fail(err, "CRA "+args[0])
	fmt.Println(body)
}

func handleCRACandidates(config CLIConfig, args []string) {
	sub := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	label := strings.TrimSpace("CRA candidates " + sub)
	cmd := flag.NewFlagSet(label, flag.ExitOnError)
	var status, id, reason, awareness, title *string
	switch sub {
	case "":
		status = cmd.String("status", "", "open, dismissed or confirmed")
	case "dismiss":
		id = cmd.String("id", "", "candidate UUID")
		reason = cmd.String("reason", "", "why this is not reportable")
	case "confirm":
		id = cmd.String("id", "", "candidate UUID")
		awareness = cmd.String("awareness", "", "when you became aware (RFC3339)")
		title = cmd.String("title", "", "case title")
	default:
		fail(fmt.Errorf("unknown subcommand %q", sub), "CRA candidates")
	}
	cmd.Parse(args)
	if cmd.NArg() != 0 {
		fail(fmt.Errorf("unexpected positional arguments"), label)
	}

	path := "/api/v1/cra/candidates"
	var body string
	var err error
	if sub == "" {
		if *status != "" {
			path += "?status=" + url.QueryEscape(*status)
		}
		body, err = getList(config, path)
	} else {
		parsed, parseErr := uuid.Parse(*id)
		fail(parseErr, "--id must be a valid UUID")
		var payload map[string]string
		if sub == "dismiss" {
			if *reason == "" {
				fail(fmt.Errorf("--reason is required"), label)
			}
			payload = map[string]string{"reason": *reason}
		} else {
			if *awareness == "" || *title == "" {
				fail(fmt.Errorf("--awareness and --title are required"), label)
			}
			_, timeErr := time.Parse(time.RFC3339, *awareness)
			fail(timeErr, "--awareness must be RFC3339")
			payload = map[string]string{"awareness_at": *awareness, "title": *title}
		}
		body, err = jsonRequest(config, http.MethodPost, path+"/"+parsed.String()+"/"+sub, payload)
	}
	fail(err, label)
	fmt.Println(body)
}
