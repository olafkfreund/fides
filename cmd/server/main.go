package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"fides/pkg/ai"
	"fides/pkg/api"
	fidesdb "fides/pkg/db"
	"fides/pkg/events"
	"fides/pkg/gitstatus"
	"fides/pkg/servicenow"
	"fides/pkg/siem"
	"fides/pkg/slack"
	"fides/pkg/storage"
	"fides/pkg/vault"
	"fides/pkg/version"
	"fides/pkg/vulnfeed"
	"fides/pkg/webhooks"

	_ "github.com/lib/pq"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	dbDSN := os.Getenv("DB_DSN")
	if dbDSN == "" {
		log.Fatal("DB_DSN environment variable is required (e.g. \"host=... user=... password=... dbname=fides sslmode=verify-full\"). " +
			"Refusing to start with an embedded credential/default.")
	}

	log.Printf("Connecting to database...")
	db, err := sql.Open("postgres", dbDSN)
	if err != nil {
		log.Fatalf("Failed to open database: %v", err)
	}
	defer db.Close()

	// Retire pooled connections before anything upstream does. Go's default
	// lifetime is unlimited, so a conn can idle for hours until RDS or a NAT
	// gateway drops it, and the pool then hands out the corpse. Unpinned
	// *sql.DB queries retry onto a fresh conn and hide that; the RLS path
	// (db.ScopedConn) pins a *sql.Conn, where one driver.ErrBadConn closes the
	// pinned conn outright — every later query on it then fails ErrConnDone.
	//
	// NOT a proven fix for the production ErrConnDone reports (see the issue):
	// those logs carry no "bad connection" line, so the conn was closed by
	// something other than a network reap. This is hardening on a real gap,
	// not a diagnosis. Do not close that issue on the strength of this.
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)

	if err := db.Ping(); err != nil {
		log.Fatalf("Failed to establish database connection ping: %v", err)
	}

	// Apply schema migrations on startup (idempotent) unless disabled. Keeps the
	// live DB in sync with the code's expected schema.
	if os.Getenv("FIDES_AUTO_MIGRATE") != "false" {
		// Both steps run under one advisory lock. A rolling update has the
		// outgoing and incoming pod doing schema setup against the same
		// database simultaneously, and Postgres kills the loser with
		// "tuple concurrently updated" -- fatal at startup. See WithSchemaLock.
		if err := fidesdb.WithSchemaLock(context.Background(), db, func(ctx context.Context) error {
			if err := fidesdb.Migrate(ctx, db); err != nil {
				return fmt.Errorf("apply database migrations: %w", err)
			}
			log.Printf("Database migrations applied")

			// The RLS policies are applied SEPARATELY and on every boot, not as
			// a numbered migration: schema-rls.sql is idempotent and also
			// self-heals databases carrying an older policy set, which a
			// run-once migration could never do. Only when RLS is actually
			// enabled -- applying tenant policies to a deployment that does not
			// set app.current_org per request would hide every row from every
			// query.
			if fidesdb.RLSEnabled() {
				if err := fidesdb.ApplyRLS(ctx, db); err != nil {
					return err
				}
				log.Printf("RLS policies applied")

				// Applying the policies and being constrained by them are
				// different things. A superuser ignores every policy, and the
				// stock postgres image makes POSTGRES_USER one -- so the
				// obvious deployment would apply RLS, log success, and isolate
				// nothing. Refuse to start rather than let the line above imply
				// an isolation that is not there; FIDES_RLS_ENABLED=false is
				// the way to run without it deliberately.
				if err := fidesdb.RequireRLSEffective(ctx, db); err != nil {
					return err
				}
				log.Printf("RLS policies are being enforced for this connection")
			}
			return nil
		}); err != nil {
			log.Fatalf("Failed to prepare the database schema: %v", err)
		}
	}

	var store storage.StorageBackend
	storageDriver := os.Getenv("STORAGE_DRIVER")
	if storageDriver == "s3" {
		region := os.Getenv("AWS_REGION")
		if region == "" {
			region = "eu-west-2"
		}
		log.Printf("Initializing Fides S3 storage in region %s...", region)
		store, err = storage.NewS3Storage(context.Background(), region)
		if err != nil {
			log.Fatalf("Failed to initialize S3 storage: %v", err)
		}
	} else {
		storageDir := os.Getenv("STORAGE_LOCAL_DIR")
		if storageDir == "" {
			storageDir = "./data/evidence"
		}
		log.Printf("Initializing Fides local storage at %s...", storageDir)
		store, err = storage.NewLocalStorage(storageDir)
		if err != nil {
			log.Fatalf("Failed to initialize storage: %v", err)
		}
	}

	// Dynamic LLM provider selection
	var llm ai.LLMClient
	aiProvider := os.Getenv("AI_PROVIDER")
	switch aiProvider {
	case "ollama":
		endpoint := os.Getenv("AI_OLLAMA_ENDPOINT")
		if endpoint == "" {
			endpoint = "http://localhost:11434"
		}
		model := os.Getenv("AI_MODEL")
		if model == "" {
			model = "llama3:8b"
		}
		log.Printf("Connecting to Ollama provider (endpoint: %s, model: %s)...", endpoint, model)
		llm = ai.NewOllamaClient(endpoint, model)
	case "llamacpp":
		endpoint := os.Getenv("AI_LLAMACPP_ENDPOINT")
		if endpoint == "" {
			endpoint = "http://localhost:8080"
		}
		log.Printf("Connecting to llama.cpp provider (endpoint: %s)...", endpoint)
		llm = ai.NewLlamaCppClient(endpoint)
	case "gemini":
		apiKey := os.Getenv("GEMINI_API_KEY")
		model := os.Getenv("AI_MODEL")
		log.Printf("Connecting to Gemini provider (model: %s)...", model)
		llm = ai.NewGeminiClient(apiKey, model)
	}

	// Initialize Fides Server
	server := api.NewServer(db, store, llm)

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           server.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20, // 1 MiB
	}

	api.WarnLedgerConfig()
	api.WarnAdmissionConfig()
	vulnfeed.WarnVulnFeedConfig()

	// Graceful shutdown on SIGINT/SIGTERM.
	go func() {
		log.Printf("Fides API Server %s running on port %s...", version.String(), port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server failed: %v", err)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Periodically purge expired persistent sessions (no-op for the in-memory
	// store, which evicts lazily). Stops with ctx.
	if os.Getenv("FIDES_DB_SESSIONS") == "true" {
		go func() {
			ticker := time.NewTicker(1 * time.Hour)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if n, err := server.Sessions.CleanupExpired(ctx); err != nil {
						log.Printf("session cleanup failed: %v", err)
					} else if n > 0 {
						log.Printf("purged %d expired sessions", n)
					}
				}
			}
		}()
	}

	// Outbound event dispatcher (opt-in via FIDES_EVENTS_ENABLED). Sinks are
	// registered by integration features (webhooks, ServiceNow, CI/CD gates);
	// with none registered it idles, leaving events durably queued. Stops with ctx.
	if os.Getenv("FIDES_EVENTS_ENABLED") == "true" {
		secrets := vault.NewProvider(ctx)
		gs := gitstatus.NewSink(gitstatus.NewDBLoader(db, secrets), os.Getenv("FIDES_PUBLIC_URL"))
		// fides/gate is additive and on by default; the switch is a kill switch (#574).
		if os.Getenv("FIDES_GITSTATUS_GATE") != "false" {
			gs.Gate = server.PublishGate
		}
		sinks := []events.Sink{
			webhooks.NewSink(webhooks.NewDBLoader(db, secrets)),
			gs,
			servicenow.NewITOMSink(servicenow.NewDBLoader(db, secrets)),
			servicenow.NewCMDBSink(servicenow.NewDBLoader(db, secrets)),
			func() events.Sink {
				l := servicenow.NewDBLoader(db, secrets)
				return servicenow.NewGRCSink(l, l)
			}(),
			slack.NewSink(slack.NewDBLoader(db, secrets)),
		}
		// Optional SIEM forwarding: stream every event to a Splunk HEC endpoint.
		// Require the token because Splunk rejects unauthenticated deliveries.
		if hecURL := os.Getenv("FIDES_SIEM_HEC_URL"); hecURL != "" {
			if hecToken := os.Getenv("FIDES_SIEM_HEC_TOKEN"); hecToken != "" {
				sinks = append(sinks, siem.NewSplunkSink(hecURL, hecToken))
				log.Printf("SIEM sink enabled (Splunk HEC)")
			} else {
				log.Printf("FIDES_SIEM_HEC_URL set but FIDES_SIEM_HEC_TOKEN empty; SIEM sink disabled")
			}
		}
		// Optional SIEM forwarding via OpenTelemetry logs (OTLP/HTTP).
		if otlpURL := os.Getenv("FIDES_SIEM_OTLP_ENDPOINT"); otlpURL != "" {
			sinks = append(sinks, siem.NewOTLPSink(otlpURL, os.Getenv("FIDES_SIEM_OTLP_TOKEN")))
			log.Printf("SIEM sink enabled (OTLP logs)")
		}
		names := make([]string, 0, len(sinks))
		for _, sk := range sinks {
			names = append(names, sk.Name())
		}
		go events.NewDispatcher(db, sinks...).Run(ctx)
		go api.RunCRAReminders(ctx, db, time.Now)
		// Derived from the slice, never restated: this line is what people grep
		// to confirm what is actually live, and a hand-written list drifts. It
		// had already lost the Slack sink before it lost the GRC one.
		log.Printf("Event dispatcher enabled (%d sinks: %s)", len(names), strings.Join(names, ", "))
	}

	// Public vulnerability feeds (KEV, EPSS, and the OSV dumps named in
	// FIDES_VULN_FEED_ECOSYSTEMS): off unless FIDES_VULN_FEEDS is download or
	// import; independent of FIDES_EVENTS_ENABLED. Stops with ctx.
	open, every, feedsOn := vulnfeed.FromEnv()
	if feedsOn {
		importers := append([]vulnfeed.Importer{vulnfeed.KEV, vulnfeed.EPSS}, vulnfeed.OSVImporters()...)
		go vulnfeed.Run(ctx, db, open, every, importers...)
	}
	// Exposure matching over that data: off unless FIDES_EXPOSURE_MATCH_ENABLED
	// is true. Stops with ctx.
	if interval, on := api.ExposureMatchingFromEnv(feedsOn); on {
		go api.RunExposureMatching(ctx, db, interval, time.Now)
		log.Printf("Exposure matching enabled (every %s)", interval)
	} else if os.Getenv("FIDES_CRA_CANDIDATES_ENABLED") == "true" {
		log.Printf("WARNING: FIDES_CRA_CANDIDATES_ENABLED is set but exposure matching is off: no CRA candidates will be created")
	}

	<-ctx.Done()

	log.Printf("Shutdown signal received, draining connections...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("HTTP shutdown error: %v", err)
	}
}
