package vulnfeed

import (
	"context"
	"database/sql"
	"log"
	"time"
)

// Importer is one feed's import function.
type Importer struct {
	Name string
	Fn   func(context.Context, *sql.DB, Opener) (string, int, error)
}

// The feeds this package imports.
var (
	KEV  = Importer{Name: "kev", Fn: ImportKEV}
	EPSS = Importer{Name: "epss", Fn: ImportEPSS}
)

// Run imports every feed once at start and then once per interval until ctx
// ends. Errors are logged per feed; one failing feed does not stop the others.
func Run(ctx context.Context, db *sql.DB, open Opener, interval time.Duration, importers ...Importer) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		for _, im := range importers {
			rev, n, err := im.Fn(ctx, db, open)
			switch {
			case err != nil:
				if ctx.Err() == nil {
					log.Printf("vulnfeed: %s import failed: %v", im.Name, err)
				}
			case n == 0:
				log.Printf("vulnfeed: %s revision %s unchanged", im.Name, rev)
			default:
				log.Printf("vulnfeed: %s revision %s, %d rows", im.Name, rev, n)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
