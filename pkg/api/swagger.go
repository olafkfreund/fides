package api

import (
	"net/http"
)

// SwaggerUIHTML serves the Swagger UI web client loaded via CDN
const SwaggerUIHTML = `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>Fides API Documentation</title>
    <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5.9.0/swagger-ui.css" />
    <link rel="icon" type="image/png" href="https://unpkg.com/swagger-ui-dist@5.9.0/favicon-32x32.png" sizes="32x32" />
    <style>
      html { box-sizing: border-box; overflow: -grow-y; }
      *, *:before, *:after { box-sizing: inherit; }
      body { margin:0; background: #fafafa; }
    </style>
  </head>
  <body>
    <div id="swagger-ui"></div>
    <script src="https://unpkg.com/swagger-ui-dist@5.9.0/swagger-ui-bundle.js"></script>
    <script src="https://unpkg.com/swagger-ui-dist@5.9.0/swagger-ui-standalone-preset.js"></script>
    <script>
      window.onload = () => {
        window.ui = SwaggerUIBundle({
          url: '/api/v1/swagger.json',
          dom_id: '#swagger-ui',
          presets: [
            SwaggerUIBundle.presets.apis,
            SwaggerUIStandalonePreset
          ],
          layout: "BaseLayout",
          deepLinking: true,
          showExtensions: true,
          showCommonExtensions: true
        });
      };
    </script>
  </body>
</html>`

// SwaggerJSON holds the OpenAPI 3.0 specification for Fides
const SwaggerJSON = `{
  "openapi": "3.0.3",
  "info": {
    "title": "Fides Compliance & Provenance API",
    "description": "Fides supply-chain integrity & compliance API \u2014 build trails, artifacts, attestations, JQ policies, and LLM-assisted compliance.\n\nEvery /api/v1 route the server registers appears here; a route added without an entry fails TestEveryRouteIsDocumented. Entries marked \"schemas not yet described\" are complete as to path, method and auth, and incomplete as to body shape \u2014 see docs/cli-reference.md for those.\n\nPaginated collection responses remain JSON arrays. The default page size is 100, with a maximum of 500. Clients that make a single request receive only the first page. Follow the response Link with rel=\"next\" until that relation is absent. The cursor is scoped to the authenticated tenant, collection path and filters.",
    "version": "1.0.0"
  },
  "servers": [
    {
      "url": "/api/v1",
      "description": "Relative API Server Gateway"
    }
  ],
  "paths": {
    "/exposure": {
      "get": {
        "summary": "Open, unsuppressed findings and where they run or ran",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "description": "Invalid parameter"
          }
        },
        "parameters": [
          {
            "name": "vuln",
            "in": "query",
            "required": false,
            "schema": {
              "type": "string"
            },
            "description": "Vulnerability id or alias"
          },
          {
            "name": "severity",
            "in": "query",
            "required": false,
            "schema": {
              "type": "string",
              "enum": [
                "CRITICAL",
                "HIGH",
                "MEDIUM",
                "LOW",
                "UNKNOWN"
              ]
            },
            "description": "Matches max_severity"
          },
          {
            "name": "kev",
            "in": "query",
            "required": false,
            "schema": {
              "type": "boolean"
            }
          },
          {
            "name": "fixable",
            "in": "query",
            "required": false,
            "schema": {
              "type": "boolean"
            }
          },
          {
            "name": "environment",
            "in": "query",
            "required": false,
            "schema": {
              "type": "string",
              "format": "uuid"
            }
          },
          {
            "name": "tier",
            "in": "query",
            "required": false,
            "schema": {
              "type": "string",
              "enum": [
                "production",
                "staging",
                "dev"
              ]
            }
          },
          {
            "name": "running",
            "in": "query",
            "required": false,
            "schema": {
              "type": "boolean"
            },
            "description": "environment, tier, running and sla hold on one exposure entry"
          },
          {
            "name": "sla",
            "in": "query",
            "required": false,
            "schema": {
              "type": "string",
              "enum": ["breached"]
            },
            "description": "Only items with an entry past its due date. Each entry carries sla (days, published_at, first_known, clock_start, due_at, state), null when no SLA applies"
          },
          {
            "name": "accepted",
            "in": "query",
            "required": false,
            "schema": {
              "type": "boolean"
            },
            "description": "Covered by an active vulnerability acceptance. With environment, tier or running it holds on the same exposure entry, alone on the item"
          },
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      }
    },
    "/exposure/coverage": {
      "get": {
        "summary": "Running digests Fides can and cannot judge, feed revisions and the last match run",
        "responses": {
          "200": {
            "description": "Coverage counts"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/exposure/slas": {
      "get": {
        "summary": "Remediation SLA days per severity; null means no SLA",
        "responses": {
          "200": {
            "description": "critical_days, high_days, medium_days, low_days"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      },
      "put": {
        "summary": "Replace the remediation SLA days (admin); all four keys are required",
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "required": ["critical_days", "high_days", "medium_days", "low_days"],
                "additionalProperties": false,
                "properties": {
                  "critical_days": { "type": "integer", "minimum": 1, "maximum": 3650, "nullable": true },
                  "high_days": { "type": "integer", "minimum": 1, "maximum": 3650, "nullable": true },
                  "medium_days": { "type": "integer", "minimum": 1, "maximum": 3650, "nullable": true },
                  "low_days": { "type": "integer", "minimum": 1, "maximum": 3650, "nullable": true }
                }
              }
            }
          }
        },
        "responses": {
          "200": {
            "description": "The saved values"
          },
          "400": {
            "description": "Invalid body"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Admin role required"
          }
        }
      }
    },
    "/exposure/packages": {
      "get": {
        "summary": "Artifacts containing a package, what runs now and what ever ran (VEX does not apply)",
        "responses": {
          "200": {
            "description": "Artifacts, warnings and a truncated flag"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "description": "Invalid parameter"
          }
        },
        "parameters": [
          {
            "name": "purl",
            "in": "query",
            "required": true,
            "schema": {
              "type": "string"
            },
            "description": "Package URL, with or without a version"
          },
          {
            "name": "below",
            "in": "query",
            "required": false,
            "schema": {
              "type": "string"
            },
            "description": "Keep components with a lower semantic version"
          }
        ]
      }
    },
    "/impact": {
      "get": {
        "summary": "Artifacts affected by a CVE and the environments running them now (latest snapshot; archived excluded; VEX not_affected suppressed)",
        "parameters": [
          {
            "name": "cve",
            "in": "query",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Affected artifacts, each with its running environments; every environment entry has environment, type, runtime_digest, since (first seen in this environment), and snapshot_at (the environment's latest report)."
          }
        }
      }
    },
    "/exposure/ledger": {
      "get": {
        "summary": "The exposure ledger: the server-written trail of vuln-exposure attestations, for export as signed audit packs",
        "responses": {
          "200": {
            "description": "flow_id, trail_id (current segment), count, and trails (trail_id, name, count per segment). Creates the flow and first trail if missing."
          }
        }
      }
    },
    "/vex": {
      "post": {
        "summary": "Record a VEX statement (product '' or an artifact sha256, optional subcomponent purl)",
        "responses": {
          "201": {
            "description": "Created"
          }
        }
      }
    },
    "/vex/openvex": {
      "post": {
        "summary": "Import an OpenVEX document (all or nothing, admin)",
        "responses": {
          "201": {
            "description": "Created"
          }
        }
      }
    },
    "/vulnerabilities/backfill": {
      "post": {
        "summary": "Backfill the CVE index from existing trivy/snyk/sarif attestations (admin)",
        "responses": {
          "200": {
            "description": "Success"
          }
        }
      }
    },
    "/metrics/dora": {
      "get": {
        "summary": "DORA metrics: deployment frequency, change-failure rate, lead time, MTTR",
        "parameters": [
          {
            "name": "days",
            "in": "query",
            "schema": {
              "type": "integer"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Success"
          }
        }
      }
    },
    "/trails/{id}/verify-chain": {
      "get": {
        "summary": "Verify a trail's tamper-evidence chain (+ external RFC3161 anchor status)",
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string",
              "format": "uuid"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Success"
          }
        }
      }
    },
    "/trails/{id}/anchor": {
      "post": {
        "summary": "Anchor a trail's chain head to an external RFC3161 timestamp authority (admin)",
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string",
              "format": "uuid"
            }
          }
        ],
        "responses": {
          "201": {
            "description": "Created"
          }
        }
      }
    },
    "/reports/framework/{framework}": {
      "get": {
        "summary": "Auditor-ready per-framework report (SOC2/ISO27001/.../SLSA/CRA); ?format=oscal for OSCAL",
        "parameters": [
          {
            "name": "framework",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Success"
          }
        }
      }
    },
    "/reports/cra-incidents": {
      "get": {
        "summary": "EU CRA 24h exploited-vulnerability / incident reporting set",
        "parameters": [
          {
            "name": "hours",
            "in": "query",
            "schema": {
              "type": "integer"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Success"
          }
        }
      }
    },
    "/cra/candidates": {
      "get": {
        "summary": "List CRA triage candidates",
        "description": "A candidate is not a CRA case: no reporting clock runs until an admin confirms it.",
        "parameters": [
          {
            "name": "status",
            "in": "query",
            "schema": {
              "type": "string",
              "enum": [
                "open",
                "dismissed",
                "confirmed"
              ]
            }
          }
        ],
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "400": {
            "description": "Invalid status"
          }
        }
      }
    },
    "/cra/candidates/{id}/dismiss": {
      "post": {
        "summary": "Dismiss a CRA triage candidate",
        "responses": {
          "200": {
            "description": "Dismissed candidate"
          },
          "400": {
            "description": "Invalid request"
          },
          "403": {
            "description": "Forbidden"
          },
          "404": {
            "description": "Not found"
          },
          "409": {
            "description": "Candidate is not open"
          }
        },
        "description": "Requires a tenant Admin. Body: reason (1 to 2000 characters)."
      },
      "parameters": [
        {
          "name": "id",
          "in": "path",
          "required": true,
          "schema": {
            "type": "string",
            "format": "uuid"
          }
        }
      ]
    },
    "/cra/candidates/{id}/confirm": {
      "post": {
        "summary": "Confirm a CRA triage candidate and open its case",
        "responses": {
          "201": {
            "description": "Case with deadlines, candidate_id and unlinked_artifacts"
          },
          "400": {
            "description": "Invalid request"
          },
          "403": {
            "description": "Forbidden"
          },
          "404": {
            "description": "Not found"
          },
          "409": {
            "description": "Candidate is not open"
          }
        },
        "description": "Requires a tenant Admin. Body: awareness_at (required, not in the future) and title."
      },
      "parameters": [
        {
          "name": "id",
          "in": "path",
          "required": true,
          "schema": {
            "type": "string",
            "format": "uuid"
          }
        }
      ]
    },
    "/cra/cases": {
      "get": {
        "summary": "List CRA reporting cases",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          }
        }
      },
      "post": {
        "summary": "Create a CRA reporting case",
        "responses": {
          "201": {
            "description": "Case created"
          },
          "403": {
            "description": "Forbidden"
          }
        },
        "description": "Requires a tenant Writer or Admin. Request schemas not yet described."
      }
    },
    "/cra/cases/{id}": {
      "get": {
        "summary": "Read a CRA case and its reporting history",
        "responses": {
          "200": {
            "description": "Case and history"
          }
        }
      },
      "patch": {
        "summary": "Link CRA evidence or update reporting milestones",
        "responses": {
          "200": {
            "description": "Updated case and history"
          },
          "403": {
            "description": "Forbidden"
          }
        },
        "description": "Requires a tenant Writer or Admin. Request schemas not yet described."
      },
      "parameters": [
        {
          "name": "id",
          "in": "path",
          "required": true,
          "schema": {
            "type": "string",
            "format": "uuid"
          }
        }
      ]
    },
    "/cra/cases/{id}/exports": {
      "post": {
        "summary": "Save a CRA filing worksheet",
        "responses": {
          "201": {
            "description": "Stored worksheet and SHA-256 digest"
          },
          "403": {
            "description": "Forbidden"
          }
        },
        "description": "Requires a tenant Writer or Admin. Request schemas not yet described."
      },
      "parameters": [
        {
          "name": "id",
          "in": "path",
          "required": true,
          "schema": {
            "type": "string",
            "format": "uuid"
          }
        }
      ]
    },
    "/cra/cases/{id}/submissions": {
      "post": {
        "summary": "Record a confirmed CRA filing",
        "responses": {
          "200": {
            "description": "Existing filing record"
          },
          "201": {
            "description": "Filing recorded"
          },
          "403": {
            "description": "Forbidden"
          }
        },
        "description": "Requires a tenant Writer or Admin. Request schemas not yet described."
      },
      "parameters": [
        {
          "name": "id",
          "in": "path",
          "required": true,
          "schema": {
            "type": "string",
            "format": "uuid"
          }
        }
      ]
    },
    "/controls/import-framework": {
      "post": {
        "summary": "Adopt a regulated framework's control catalog",
        "responses": {
          "201": {
            "description": "Created"
          }
        }
      }
    },
    "/orgs": {
      "get": {
        "summary": "List all organizations (tenants)",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "summary": "Create a new organization",
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "name": {
                    "type": "string"
                  },
                  "description": {
                    "type": "string"
                  }
                },
                "required": [
                  "name"
                ]
              }
            }
          }
        },
        "responses": {
          "201": {
            "description": "Created"
          }
        }
      }
    },
    "/flows": {
      "get": {
        "summary": "List compliance flows for a tenant",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          },
          {
            "$ref": "#/components/parameters/CollectionName"
          }
        ]
      },
      "post": {
        "summary": "Register a new flow (pipeline component)",
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "org_id": {
                    "type": "string",
                    "format": "uuid"
                  },
                  "name": {
                    "type": "string"
                  },
                  "description": {
                    "type": "string"
                  }
                },
                "required": [
                  "org_id",
                  "name"
                ]
              }
            }
          }
        },
        "responses": {
          "201": {
            "description": "Created"
          }
        }
      }
    },
    "/trails": {
      "post": {
        "summary": "Start a new build trail (execution run)",
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "flow_id": {
                    "type": "string",
                    "format": "uuid"
                  },
                  "name": {
                    "type": "string"
                  },
                  "git_repository": {
                    "type": "string"
                  },
                  "git_commit": {
                    "type": "string"
                  },
                  "git_branch": {
                    "type": "string"
                  },
                  "git_message": {
                    "type": "string"
                  }
                },
                "required": [
                  "flow_id",
                  "name"
                ]
              }
            }
          }
        },
        "responses": {
          "201": {
            "description": "Created"
          }
        }
      }
    },
    "/artifacts": {
      "get": {
        "summary": "List all registered artifacts",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "summary": "Report a build artifact digest",
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "org_id": {
                    "type": "string",
                    "format": "uuid"
                  },
                  "trail_id": {
                    "type": "string",
                    "format": "uuid"
                  },
                  "sha256": {
                    "type": "string",
                    "maxLength": 64
                  },
                  "name": {
                    "type": "string"
                  },
                  "type": {
                    "type": "string"
                  }
                },
                "required": [
                  "org_id",
                  "sha256",
                  "name"
                ]
              }
            }
          }
        },
        "responses": {
          "201": {
            "description": "Registered"
          },
          "409": {
            "description": "Digest already bound to a different trail (body: \"artifact is bound to trail <id>\"), or registered by another tenant (body: \"artifact could not be registered\")."
          }
        }
      }
    },
    "/attestations": {
      "post": {
        "summary": "Record a security scan, test report, or evidence",
        "description": "Multi-part form payload containing raw files and metadata. Symmetric AES-256-GCM payload encryption supported.",
        "requestBody": {
          "required": true,
          "content": {
            "multipart/form-data": {
              "schema": {
                "type": "object",
                "properties": {
                  "trail_id": {
                    "type": "string",
                    "format": "uuid"
                  },
                  "artifact_sha256": {
                    "type": "string"
                  },
                  "name": {
                    "type": "string"
                  },
                  "type_name": {
                    "type": "string"
                  },
                  "payload": {
                    "type": "string"
                  },
                  "encrypted": {
                    "type": "string",
                    "enum": [
                      "true",
                      "false"
                    ]
                  },
                  "attachments": {
                    "type": "string",
                    "format": "binary"
                  }
                },
                "required": [
                  "trail_id",
                  "name",
                  "type_name",
                  "payload"
                ]
              }
            }
          }
        },
        "responses": {
          "201": {
            "description": "Attestation recorded",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "required": [
                    "validation_errors"
                  ],
                  "properties": {
                    "validation_errors": {
                      "$ref": "#/components/schemas/AttestationValidationErrors"
                    }
                  }
                }
              }
            }
          },
          "403": {
            "description": "The type_name is reserved for the server: segregation-of-duties, flag.changed, servicenow-change, branch-protection, cra.submission"
          }
        }
      }
    },
    "/compliance": {
      "get": {
        "summary": "Evaluate policy gate compliance for an artifact digest",
        "parameters": [
          {
            "name": "sha256",
            "in": "query",
            "required": true,
            "schema": {
              "type": "string"
            }
          },
          {
            "name": "policy",
            "in": "query",
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Success"
          }
        }
      }
    },
    "/environments": {
      "get": {
        "summary": "List tracked runtime environments & drifts",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          },
          {
            "$ref": "#/components/parameters/CollectionName"
          }
        ]
      },
      "post": {
        "summary": "Create or re-register an environment",
        "description": "Requires Admin. By default, an existing name is updated and unarchived.",
        "parameters": [
          {
            "name": "create_only",
            "in": "query",
            "description": "Require a new name, including when the existing environment is archived.",
            "schema": { "type": "boolean", "default": false }
          }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "allOf": [
                  { "$ref": "#/components/schemas/EnvironmentFields" },
                  { "required": ["name", "type"] }
                ]
              }
            }
          }
        },
        "responses": {
          "201": { "$ref": "#/components/responses/Environment" },
          "400": { "description": "Invalid environment" },
          "401": { "description": "Authentication required" },
          "403": { "description": "Insufficient role" },
          "409": { "description": "Environment name already exists" }
        }
      }
    },
    "/environments/{id}": {
      "parameters": [
        {
          "name": "id",
          "in": "path",
          "required": true,
          "schema": { "type": "string", "format": "uuid" }
        }
      ],
      "get": {
        "summary": "Get an environment by UUID",
        "responses": {
          "200": { "$ref": "#/components/responses/Environment" },
          "400": { "description": "Invalid environment UUID" },
          "401": { "description": "Authentication required" },
          "404": { "description": "Environment not found in the authenticated organization" }
        }
      },
      "patch": {
        "summary": "Update an environment by UUID",
        "description": "Requires Admin. Omitted fields retain their values. Updates preserve archive status and snapshot history.",
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/EnvironmentFields" }
            }
          }
        },
        "responses": {
          "200": { "$ref": "#/components/responses/Environment" },
          "400": { "description": "Invalid environment UUID or fields" },
          "401": { "description": "Authentication required" },
          "403": { "description": "Insufficient role" },
          "404": { "description": "Environment not found in the authenticated organization" },
          "409": { "description": "Environment name already exists" }
        }
      }
    },
    "/tenant/settings": {
      "get": {
        "summary": "Get multi-tenant storage, secrets, and SSO configurations",
        "parameters": [
          {
            "name": "org_id",
            "in": "query",
            "schema": {
              "type": "string",
              "format": "uuid"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Success"
          }
        }
      },
      "post": {
        "summary": "Update storage, vault, and SSO configurations",
        "responses": {
          "200": {
            "description": "Saved"
          }
        }
      }
    },
    "/tenant/users": {
      "get": {
        "summary": "List all configured users and roles",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "summary": "Add or update a user and role",
        "responses": {
          "200": {
            "description": "Saved"
          }
        }
      }
    },
    "/tenant/group-mappings": {
      "get": {
        "summary": "List external SSO groups mappings",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "summary": "Create/update an SSO group mapping to a role",
        "responses": {
          "200": {
            "description": "Saved"
          }
        }
      }
    },
    "/telemetry/metrics": {
      "get": {
        "summary": "JSON metrics format for portal dashboard",
        "responses": {
          "200": {
            "description": "Success"
          }
        }
      }
    },
    "/admission/validate": {
      "post": {
        "tags": [
          "Admission"
        ],
        "summary": "Admission Validate",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/admission/validate/{token}": {
      "post": {
        "tags": [
          "Admission"
        ],
        "summary": "Admission Validate (token)",
        "description": "Kubernetes ValidatingAdmissionWebhook entry point authenticated by the FIDES_ADMISSION_TOKEN path token. A wrong or unconfigured token returns an empty 404. Request and response are an admission.k8s.io/v1 AdmissionReview.",
        "parameters": [
          {
            "name": "token",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "AdmissionReview with the verdict"
          },
          "404": {
            "description": "Wrong or unconfigured token (empty body)"
          }
        }
      }
    },
    "/ai-assessments": {
      "get": {
        "tags": [
          "Ai Assessments"
        ],
        "summary": "List A I Assessments",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      }
    },
    "/ai/chat": {
      "post": {
        "tags": [
          "Ai"
        ],
        "summary": "A I Chat",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/ai/generate-policy": {
      "post": {
        "tags": [
          "Ai"
        ],
        "summary": "A I Generate Policy",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/ai/lint-policy": {
      "post": {
        "tags": [
          "Ai"
        ],
        "summary": "A I Lint Policy",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/attest/fetch": {
      "post": {
        "tags": [
          "Attest"
        ],
        "summary": "Attest Fetch",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/attestation-types": {
      "get": {
        "tags": [
          "Attestation Types"
        ],
        "summary": "List tenant attestation types",
        "responses": {
          "200": {
            "description": "A page of attestation types",
            "content": {
              "application/json": {
                "schema": {
                  "type": "array",
                  "items": {
                    "$ref": "#/components/schemas/AttestationType"
                  }
                }
              }
            },
            "headers": {
              "Link": {
                "$ref": "#/components/headers/NextPage"
              }
            }
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          },
          "401": {
            "description": "Authentication required"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "tags": [
          "Attestation Types"
        ],
        "summary": "Create attestation type",
        "description": "Admin only. The authenticated tenant owns the new type.",
        "responses": {
          "201": {
            "$ref": "#/components/responses/AttestationType"
          },
          "400": {
            "description": "Invalid request or JSON Schema"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Admin role required"
          },
          "409": {
            "description": "Attestation type name already exists"
          }
        },
        "requestBody": {
          "$ref": "#/components/requestBodies/AttestationType"
        }
      }
    },
    "/attestation-types/{id}": {
      "parameters": [
        {
          "name": "id",
          "in": "path",
          "required": true,
          "schema": {
            "type": "string",
            "format": "uuid"
          }
        }
      ],
      "get": {
        "tags": [
          "Attestation Types"
        ],
        "summary": "Get attestation type",
        "responses": {
          "200": {
            "$ref": "#/components/responses/AttestationType"
          },
          "400": {
            "description": "Invalid ID"
          },
          "401": {
            "description": "Authentication required"
          },
          "404": {
            "description": "Attestation type not found"
          }
        }
      },
      "patch": {
        "tags": [
          "Attestation Types"
        ],
        "summary": "Update attestation type",
        "description": "Admin only. Omitted fields retain their existing values.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/AttestationType"
          },
          "400": {
            "description": "Invalid request or JSON Schema"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Admin role required"
          },
          "404": {
            "description": "Attestation type not found"
          },
          "409": {
            "description": "Attestation type name already exists"
          }
        },
        "requestBody": {
          "$ref": "#/components/requestBodies/AttestationType"
        }
      },
      "delete": {
        "tags": [
          "Attestation Types"
        ],
        "summary": "Delete attestation type",
        "description": "Admin only.",
        "responses": {
          "204": {
            "description": "Attestation type deleted"
          },
          "400": {
            "description": "Invalid ID"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Admin role required"
          },
          "404": {
            "description": "Attestation type not found"
          }
        }
      }
    },
    "/attestation-types/schemaless": {
      "get": {
        "tags": [
          "Attestation Types"
        ],
        "summary": "Report schema-less attestation types in use",
        "description": "Read-only, any role. Lists each attestation type in use that has neither a JSON Schema nor jq rules, excluding server-written types and code.authorship. trails holds up to 50 trails on which the type is met today (every attestation of it compliant); controls holds non-archived controls that require it. These are candidates for the strict_attestation_schemas setting, not a predicted verdict: a waived control, or one already failing or missing another type, does not change.",
        "responses": {
          "200": {
            "description": "The tenant's setting and the schema-less types",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "strict_attestation_schemas": {
                      "type": "boolean"
                    },
                    "types": {
                      "type": "array",
                      "items": {
                        "type": "object",
                        "properties": {
                          "type_name": {
                            "type": "string"
                          },
                          "registered": {
                            "type": "boolean"
                          },
                          "attestations": {
                            "type": "integer"
                          },
                          "compliant_attestations": {
                            "type": "integer"
                          },
                          "trail_count": {
                            "type": "integer"
                          },
                          "trails": {
                            "type": "array",
                            "items": {
                              "type": "string",
                              "format": "uuid"
                            }
                          },
                          "controls": {
                            "type": "array",
                            "items": {
                              "type": "string"
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/attestations/{id}": {
      "get": {
        "tags": [
          "Attestations"
        ],
        "summary": "Get Attestation",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Attestation details",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "required": [
                    "validation_errors"
                  ],
                  "properties": {
                    "validation_errors": {
                      "$ref": "#/components/schemas/AttestationValidationErrors"
                    }
                  }
                }
              }
            }
          },
          "401": {
            "description": "Authentication required"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/audit-pack": {
      "get": {
        "tags": [
          "Audit Pack"
        ],
        "summary": "Audit Pack",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/auth/callback": {
      "get": {
        "tags": [
          "Auth"
        ],
        "summary": "Auth Callback",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/auth/local-login": {
      "post": {
        "tags": [
          "Auth"
        ],
        "summary": "Local Login",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/auth/login": {
      "get": {
        "tags": [
          "Auth"
        ],
        "summary": "Auth Login",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/console/stream": {
      "get": {
        "tags": [
          "Console"
        ],
        "summary": "Console Stream",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/console/summary": {
      "get": {
        "tags": [
          "Console"
        ],
        "summary": "Console Summary",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/control-catalog": {
      "get": {
        "tags": [
          "Control Catalog"
        ],
        "summary": "Control Catalog",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/controls": {
      "get": {
        "tags": [
          "Controls"
        ],
        "summary": "List Controls",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "tags": [
          "Controls"
        ],
        "summary": "Create Control",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/controls/coverage": {
      "get": {
        "tags": [
          "Controls"
        ],
        "summary": "Controls Coverage",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/controls/timeline": {
      "get": {
        "tags": [
          "Controls"
        ],
        "summary": "Control Timeline",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/controls/{id}/archive": {
      "post": {
        "tags": [
          "Controls"
        ],
        "summary": "Archive Control",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/controls/{id}/unarchive": {
      "post": {
        "tags": [
          "Controls"
        ],
        "summary": "Unarchive Control",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/controls/{key}/enforce": {
      "post": {
        "tags": [
          "Controls"
        ],
        "summary": "Enforce Control",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "key",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/environments/export": {
      "get": {
        "tags": [
          "Environments"
        ],
        "summary": "Export Environment Audit",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/environments/mcp": {
      "get": {
        "tags": [
          "Environments"
        ],
        "summary": "List Environment M C P Servers",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "tags": [
          "Environments"
        ],
        "summary": "Save Environment M C P Server",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/environments/mcp/query": {
      "post": {
        "tags": [
          "Environments"
        ],
        "summary": "Query Environment M C P Server",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/environments/mcp/verify": {
      "post": {
        "tags": [
          "Environments"
        ],
        "summary": "Verify Environment Compliance",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/environments/{id}/allowlist": {
      "get": {
        "tags": [
          "Environments"
        ],
        "summary": "List Allowlist",
        "description": "List an environment\u2019s approvals or look up approval for one exact runtime digest.",
        "responses": {
          "200": {
            "description": "Success",
            "headers": {
              "Link": {
                "$ref": "#/components/headers/NextPage"
              }
            },
            "content": {
              "application/json": {
                "schema": {
                  "oneOf": [
                    {
                      "type": "array",
                      "items": {
                        "type": "object"
                      }
                    },
                    {
                      "type": "object",
                      "required": [
                        "environment_id",
                        "artifact_sha256",
                        "approved"
                      ],
                      "properties": {
                        "environment_id": {
                          "type": "string",
                          "format": "uuid"
                        },
                        "artifact_sha256": {
                          "type": "string"
                        },
                        "approved": {
                          "type": "boolean"
                        }
                      }
                    }
                  ]
                }
              }
            }
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          },
          {
            "name": "sha",
            "in": "query",
            "description": "Exact digest for a single approval lookup. The lookup returns an object and does not use pagination.",
            "schema": {
              "type": "string"
            }
          },
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "tags": [
          "Environments"
        ],
        "summary": "Add Allowlist",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/environments/{id}/allowlist/{sha}": {
      "delete": {
        "tags": [
          "Environments"
        ],
        "summary": "Remove Allowlist",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          },
          {
            "name": "sha",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/environments/{id}/archive": {
      "post": {
        "tags": [
          "Environments"
        ],
        "summary": "Archive Environment",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/environments/{id}/policies": {
      "get": {
        "tags": [
          "Environments"
        ],
        "summary": "List Env Policies",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          },
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "tags": [
          "Environments"
        ],
        "summary": "Create Policy",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/environments/{id}/policies/{policyId}": {
      "delete": {
        "tags": [
          "Environments"
        ],
        "summary": "Delete Policy",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          },
          {
            "name": "policyId",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/environments/{id}/policy-check": {
      "get": {
        "tags": [
          "Environments"
        ],
        "summary": "Policy Check",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/environments/{id}/snapshots/diff": {
      "get": {
        "tags": [
          "Environments"
        ],
        "summary": "Snapshot Diff",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/environments/{id}/snapshots/reevaluate-change": {
      "post": {
        "tags": [
          "Environments"
        ],
        "summary": "Drift Reevaluate Change",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/environments/{id}/tags": {
      "post": {
        "tags": [
          "Environments"
        ],
        "summary": "Set Env Tags",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/environments/{id}/unarchive": {
      "post": {
        "tags": [
          "Environments"
        ],
        "summary": "Unarchive Environment",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/exceptions": {
      "get": {
        "tags": [
          "Exceptions"
        ],
        "summary": "List Exceptions",
        "description": "Lists control waivers and vulnerability acceptances, newest first. Rows carry id, control_key, reason, approved_by, created_at, expires_at, revoked, active, vuln_id, package_purl, environment_id and environment_name; the last four are null for a control waiver.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "tags": [
          "Exceptions"
        ],
        "summary": "Create Exception",
        "description": "Records a time-boxed control waiver, or with vuln_id a vulnerability risk acceptance, which marks exposure findings as accepted and waives no control. An expiry is required.",
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "required": ["reason"],
                "properties": {
                  "control_key": {"type": "string", "description": "Required without vuln_id. With vuln_id it must be empty or vulnerability."},
                  "reason": {"type": "string"},
                  "approved_by": {"type": "string", "description": "Required with vuln_id."},
                  "expires_at": {"type": "string", "format": "date-time"},
                  "expires_in_days": {"type": "integer"},
                  "vuln_id": {"type": "string", "maxLength": 128, "description": "Vulnerability id or alias to accept, case-sensitive."},
                  "package_purl": {"type": "string", "maxLength": 512, "description": "Package URL without version, qualifiers or subpath. Needs vuln_id."},
                  "environment_id": {"type": "string", "format": "uuid", "description": "An environment of the organisation. Needs vuln_id."}
                }
              }
            }
          }
        },
        "responses": {
          "201": {
            "description": "Created; echoes the stored fields, with vuln_id, package_purl and environment_id null when unset"
          },
          "400": {
            "description": "Invalid request"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/exceptions/import/snyk": {
      "post": {
        "tags": [
          "Exceptions"
        ],
        "summary": "Import .snyk ignores",
        "description": "Records each ignore of a .snyk file as a vulnerability acceptance for any package and environment, in one transaction. Ignores without a future expiry or a reason are skipped, as are entries already imported.",
        "parameters": [
          {
            "name": "approved_by",
            "in": "query",
            "required": true,
            "schema": {
              "type": "string"
            }
          },
          {
            "name": "reason_prefix",
            "in": "query",
            "required": false,
            "schema": {
              "type": "string"
            }
          }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/yaml": {
              "schema": {
                "type": "string",
                "maxLength": 1048576
              }
            }
          }
        },
        "responses": {
          "200": {
            "description": "imported count, skipped entries with a reason, and warnings"
          },
          "400": {
            "description": "Invalid request"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/exceptions/{id}/revoke": {
      "post": {
        "tags": [
          "Exceptions"
        ],
        "summary": "Revoke Exception",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/flags/changed": {
      "post": {
        "tags": [
          "Flags"
        ],
        "summary": "Record Flag Change",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/flags/history": {
      "get": {
        "tags": [
          "Flags"
        ],
        "summary": "Flag History",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      }
    },
    "/flags/webhook/{provider}": {
      "post": {
        "tags": [
          "Flags"
        ],
        "summary": "Flag Webhook",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "provider",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/evidence/flows/{flow}/trails/{trail}": {
      "get": {
        "tags": [
          "Flows"
        ],
        "summary": "Resolve Evidence Link",
        "description": "Resolves a flow and trail \u2014 each given by name or UUID; a trail also resolves by git commit SHA (newest match wins) \u2014 to a 302 redirect at the portal deep link /flows/?flow=<uuid>&trail=<uuid>. An attestation_type query parameter is forwarded unvalidated. This is the canonical, stable URL shape for evidence links written into external systems such as ServiceNow.",
        "responses": {
          "302": {
            "description": "Redirect to the portal trail view"
          },
          "401": {
            "description": "Authentication required"
          },
          "404": {
            "description": "No matching flow/trail in the caller's organization"
          }
        },
        "parameters": [
          {
            "name": "flow",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          },
          {
            "name": "trail",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          },
          {
            "name": "attestation_type",
            "in": "query",
            "required": false,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/flows/{id}/artifacts": {
      "get": {
        "tags": [
          "Flows"
        ],
        "summary": "List Flow Artifacts",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          },
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      }
    },
    "/flows/{id}/tags": {
      "post": {
        "tags": [
          "Flows"
        ],
        "summary": "Set Flow Tags",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/flows/{id}/trails": {
      "get": {
        "tags": [
          "Flows"
        ],
        "summary": "List Flow Trails",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          },
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      }
    },
    "/frameworks": {
      "get": {
        "tags": [
          "Frameworks"
        ],
        "summary": "List Frameworks",
        "description": "Bundled framework catalogs and their controls.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/logical-environments": {
      "get": {
        "tags": [
          "Logical Environments"
        ],
        "summary": "List Logical Env",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "tags": [
          "Logical Environments"
        ],
        "summary": "Create Logical Env",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/logical-environments/{id}/members": {
      "post": {
        "tags": [
          "Logical Environments"
        ],
        "summary": "Add Logical Member",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/logical-environments/{id}/members/{envId}": {
      "delete": {
        "tags": [
          "Logical Environments"
        ],
        "summary": "Remove Logical Member",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          },
          {
            "name": "envId",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/logical-environments/{id}/state": {
      "get": {
        "tags": [
          "Logical Environments"
        ],
        "summary": "Logical Env State",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/mcp": {
      "post": {
        "tags": [
          "Mcp"
        ],
        "summary": "M C P Server",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/metrics/compliance-correlation": {
      "get": {
        "tags": [
          "Metrics"
        ],
        "summary": "Compliance Correlation",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/metrics/deployment-frequency": {
      "get": {
        "tags": [
          "Metrics"
        ],
        "summary": "Deployment Frequency",
        "description": "Weekly deployment counts grouped by environment for the requested reporting window.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/policies": {
      "get": {
        "tags": [
          "Policies"
        ],
        "summary": "List Policies",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "tags": [
          "Policies"
        ],
        "summary": "Save Policy",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/policies/create": {
      "post": {
        "tags": [
          "Policies"
        ],
        "summary": "Create Policy Global",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/policies/{id}": {
      "delete": {
        "tags": [
          "Policies"
        ],
        "summary": "Delete Policy Global",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/remediation": {
      "get": {
        "tags": [
          "Remediation"
        ],
        "summary": "List Remediation",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "tags": [
          "Remediation"
        ],
        "summary": "Propose Remediation",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/remediation/{id}": {
      "get": {
        "tags": [
          "Remediation"
        ],
        "summary": "Get Remediation",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/remediation/{id}/apply": {
      "post": {
        "tags": [
          "Remediation"
        ],
        "summary": "Apply Remediation",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/remediation/{id}/approve": {
      "post": {
        "tags": [
          "Remediation"
        ],
        "summary": "Approve Remediation",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/remediation/{id}/reject": {
      "post": {
        "tags": [
          "Remediation"
        ],
        "summary": "Reject Remediation",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/risk-register": {
      "get": {
        "tags": [
          "Risk Register"
        ],
        "summary": "Risk Register",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/sdlc": {
      "get": {
        "tags": [
          "Sdlc"
        ],
        "summary": "S D L C",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/search/artifacts": {
      "get": {
        "tags": [
          "Search"
        ],
        "summary": "Search Artifacts",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      }
    },
    "/search/attestations": {
      "get": {
        "tags": [
          "Search"
        ],
        "summary": "Search Attestations",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "A page of attestation summaries",
            "headers": {
              "Link": {
                "$ref": "#/components/headers/NextPage"
              }
            },
            "content": {
              "application/json": {
                "schema": {
                  "type": "array",
                  "items": {
                    "type": "object",
                    "required": [
                      "validation_errors"
                    ],
                    "properties": {
                      "validation_errors": {
                        "$ref": "#/components/schemas/AttestationValidationErrors"
                      }
                    }
                  }
                }
              }
            }
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          },
          {
            "$ref": "#/components/parameters/CollectionName"
          }
        ]
      }
    },
    "/search/components": {
      "get": {
        "tags": [
          "Search"
        ],
        "summary": "Search Components",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      }
    },
    "/servicenow/change-check": {
      "post": {
        "tags": [
          "Servicenow"
        ],
        "summary": "Service Now Change Check",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/servicenow/change-gate": {
      "post": {
        "tags": [
          "Servicenow"
        ],
        "summary": "Service Now Change Gate",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/servicenow/change-status": {
      "get": {
        "tags": [
          "Servicenow"
        ],
        "summary": "Service Now Change Status",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/servicenow/cmdb": {
      "get": {
        "tags": [
          "Servicenow"
        ],
        "summary": "Service Now Search C M D B",
        "description": "Configuration items from the upstream ServiceNow CMDB query.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/servicenow/deployment-anchor": {
      "post": {
        "tags": [
          "Servicenow"
        ],
        "summary": "Service Now Anchor Deployment",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/servicenow/grounding": {
      "get": {
        "tags": [
          "Servicenow"
        ],
        "summary": "Service Now Grounding",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/servicenow/incident": {
      "post": {
        "tags": [
          "Servicenow"
        ],
        "summary": "Service Now Create Incident",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/servicenow/link-control": {
      "post": {
        "tags": [
          "Servicenow"
        ],
        "summary": "Service Now Link Control",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/servicenow/mcp/call": {
      "post": {
        "tags": [
          "Servicenow"
        ],
        "summary": "S N M C P Call",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/servicenow/mcp/lookup": {
      "post": {
        "tags": [
          "Servicenow"
        ],
        "summary": "S N M C P Lookup",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/servicenow/mcp/servers": {
      "get": {
        "tags": [
          "Servicenow"
        ],
        "summary": "S N M C P Servers",
        "description": "An object containing the servers discovered through the upstream ServiceNow MCP service.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/servicenow/mcp/tools": {
      "post": {
        "tags": [
          "Servicenow"
        ],
        "summary": "S N M C P Tools",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/services": {
      "get": {
        "tags": [
          "Services"
        ],
        "summary": "List Services",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "tags": [
          "Services"
        ],
        "summary": "Save Service",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/snapshots": {
      "post": {
        "tags": [
          "Snapshots"
        ],
        "summary": "Report Snapshot",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/swagger.json": {
      "get": {
        "tags": [
          "Swagger.Json"
        ],
        "summary": "Swagger J S O N",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      }
    },
    "/tenant/git-providers": {
      "get": {
        "tags": [
          "Tenant"
        ],
        "summary": "List Git Providers",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "tags": [
          "Tenant"
        ],
        "summary": "Save Git Provider",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/tenant/service-accounts": {
      "get": {
        "tags": [
          "Tenant"
        ],
        "summary": "List Service Accounts",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "tags": [
          "Tenant"
        ],
        "summary": "Create Service Account",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/tenant/service-accounts/{id}/delegation": {
      "post": {
        "tags": [
          "Tenant"
        ],
        "summary": "Set Service Account Delegation",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/tenant/service-accounts/{id}/keys": {
      "get": {
        "tags": [
          "Tenant"
        ],
        "summary": "List Service Account Keys",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          },
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "tags": [
          "Tenant"
        ],
        "summary": "Issue Service Account Key",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/tenant/service-accounts/{id}/keys/{keyId}": {
      "delete": {
        "tags": [
          "Tenant"
        ],
        "summary": "Revoke Service Account Key",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          },
          {
            "name": "keyId",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/tenant/servicenow": {
      "get": {
        "tags": [
          "Tenant"
        ],
        "summary": "Get Service Now",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      },
      "post": {
        "tags": [
          "Tenant"
        ],
        "summary": "Save Service Now",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/tenant/servicenow/events": {
      "get": {
        "tags": [
          "Tenant"
        ],
        "summary": "Service Now Events",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      }
    },
    "/tenant/slack": {
      "get": {
        "tags": [
          "Tenant"
        ],
        "summary": "Get Slack",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        }
      },
      "post": {
        "tags": [
          "Tenant"
        ],
        "summary": "Save Slack",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/tenant/attestation-settings": {
      "get": {
        "tags": [
          "Tenant"
        ],
        "summary": "Get attestation settings",
        "description": "Any role. strict_attestation_schemas is false when never set.",
        "responses": {
          "200": {
            "description": "Success",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "strict_attestation_schemas": {
                      "type": "boolean"
                    }
                  }
                }
              }
            }
          },
          "401": {
            "description": "Authentication required"
          }
        }
      },
      "post": {
        "tags": [
          "Tenant"
        ],
        "summary": "Save attestation settings",
        "description": "Admin only. With strict_attestation_schemas true, attestations reported afterwards whose type has neither a JSON Schema nor jq rules are stored non-compliant with validation error schema_missing. Stored verdicts are not changed.",
        "requestBody": {
          "required": true,
          "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "required": [
                    "strict_attestation_schemas"
                  ],
                  "properties": {
                    "strict_attestation_schemas": {
                      "type": "boolean"
                    }
                  }
                }
              }
          }
        },
        "responses": {
          "200": {
            "description": "Saved",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "strict_attestation_schemas": {
                      "type": "boolean"
                    }
                  }
                }
              }
            }
          },
          "400": {
            "description": "strict_attestation_schemas is missing or the body is invalid"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Admin role required"
          }
        }
      }
    },
    "/tenant/users/{id}/password": {
      "post": {
        "tags": [
          "Tenant"
        ],
        "summary": "Set User Password",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/tenant/webhooks": {
      "get": {
        "tags": [
          "Tenant"
        ],
        "summary": "List Webhooks",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "tags": [
          "Tenant"
        ],
        "summary": "Save Webhook",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/trails/{id}/approvals": {
      "get": {
        "tags": [
          "Trails"
        ],
        "summary": "List Approvals",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          },
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "tags": [
          "Trails"
        ],
        "summary": "Record Approval",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/trails/{id}/audit-package": {
      "get": {
        "tags": [
          "Trails"
        ],
        "summary": "Trail Audit Package",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/trails/{id}/signed-audit-pack": {
      "get": {
        "tags": ["Trails"],
        "summary": "Download a signed offline audit pack",
        "description": "Decode the X-Fides-Audit-Signature header from standard base64 and save the resulting JSON as a .sig sibling of the ZIP (pack.zip.sig). Verify with the independently distributed public key. Retain trusted public keys by key ID when the server rotates its signing key.",
        "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string", "format": "uuid"}}],
        "responses": {
          "200": {
            "description": "Finalized and signed audit ZIP",
            "headers": {
              "X-Fides-Audit-Signature": {
                "description": "Standard base64-encoded detached JSON signature",
                "schema": {"type": "string", "format": "byte"}
              }
            },
            "content": {"application/zip": {"schema": {"type": "string", "format": "binary"}}}
          },
          "401": {"description": "Authentication required"},
          "404": {"description": "Trail not found"},
          "503": {"description": "Server signing key unavailable"}
        }
      }
    },
    "/trails/{id}/change-gate": {
      "get": {
        "tags": [
          "Trails"
        ],
        "summary": "Change Gate",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    },
    "/trails/{id}/deployment-anchors": {
      "get": {
        "tags": [
          "Trails"
        ],
        "summary": "List Deployment Anchors",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          },
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      }
    },
    "/training": {
      "get": {
        "tags": [
          "Training"
        ],
        "summary": "List Training",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "$ref": "#/components/responses/CollectionPage"
          },
          "401": {
            "description": "Authentication required"
          },
          "400": {
            "$ref": "#/components/responses/InvalidPage"
          }
        },
        "parameters": [
          {
            "$ref": "#/components/parameters/PageLimit"
          },
          {
            "$ref": "#/components/parameters/PageCursor"
          }
        ]
      },
      "post": {
        "tags": [
          "Training"
        ],
        "summary": "Record Training",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/verify-branch-protection": {
      "post": {
        "tags": [
          "Verify Branch Protection"
        ],
        "summary": "Verify Branch Protection",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        }
      }
    },
    "/webhooks/{provider}": {
      "post": {
        "tags": [
          "Webhooks"
        ],
        "summary": "Inbound Webhook",
        "description": "Registered endpoint. Request and response schemas are not yet described here \u2014 see docs/cli-reference.md for the shapes this endpoint accepts.",
        "responses": {
          "200": {
            "description": "Success"
          },
          "401": {
            "description": "Authentication required"
          },
          "403": {
            "description": "Insufficient role"
          }
        },
        "parameters": [
          {
            "name": "provider",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ]
      }
    }
  },
  "components": {
    "schemas": {
      "EnvironmentFields": {
        "type": "object",
        "properties": {
          "name": { "type": "string" },
          "type": {
            "type": "string",
            "description": "Runtime type. Common values include docker, k8s, ecs, lambda, cloud-run, azure-apps, s3 and server."
          },
          "description": { "type": "string" },
          "tier": {
            "type": "string",
            "nullable": true,
            "enum": ["", "production", "staging", "dev", null],
            "description": "Lifecycle tier, set explicitly and never inferred from type. Empty means unset. On create, omitted, null or empty keeps the stored tier; on PATCH, omitted or null keeps it and empty clears it. Responses always carry a string."
          }
        }
      },
      "AttestationType": {
        "type": "object",
        "required": [
          "id",
          "org_id",
          "name",
          "description",
          "schema",
          "jq_rules",
          "created_at"
        ],
        "properties": {
          "id": {
            "type": "string",
            "format": "uuid"
          },
          "org_id": {
            "type": "string",
            "format": "uuid"
          },
          "name": {
            "type": "string"
          },
          "description": {
            "type": "string"
          },
          "schema": {
            "type": "string",
            "description": "JSON Schema encoded as a string. Empty when no schema is configured."
          },
          "jq_rules": {
            "type": "array",
            "items": {
              "type": "string"
            },
            "nullable": true
          },
          "created_at": {
            "type": "string",
            "format": "date-time"
          }
        }
      },
      "AttestationValidationErrors": {
        "type": "array",
        "maxItems": 8,
        "items": {
          "type": "object",
          "required": [
            "code",
            "message"
          ],
          "properties": {
            "code": {
              "type": "string"
            },
            "path": {
              "type": "string",
              "description": "JSON Pointer into the payload, when available."
            },
            "message": {
              "type": "string"
            }
          }
        }
      }
    },
    "requestBodies": {
      "AttestationType": {
        "required": true,
        "content": {
          "application/json": {
            "schema": {
              "type": "object",
              "properties": {
                "name": {
                  "type": "string"
                },
                "description": {
                  "type": "string"
                },
                "schema": {
                  "type": "string",
                  "nullable": true,
                  "description": "Draft 2020-12 schema encoded as a JSON string. An empty string or null clears the schema."
                },
                "jq_rules": {
                  "type": "array",
                  "items": {
                    "type": "string"
                  }
                }
              }
            }
          }
        }
      }
    },
    "parameters": {
      "PageLimit": {
        "name": "limit",
        "in": "query",
        "description": "Maximum number of items in this page.",
        "schema": {
          "type": "integer",
          "minimum": 1,
          "maximum": 500,
          "default": 100
        }
      },
      "PageCursor": {
        "name": "cursor",
        "in": "query",
        "description": "Opaque continuation from the previous next link. Keep the same tenant, path and filters.",
        "schema": {
          "type": "string"
        }
      },
      "CollectionName": {
        "name": "name",
        "in": "query",
        "description": "Filter collection items by a case-insensitive name substring.",
        "schema": {
          "type": "string"
        }
      }
    },
    "headers": {
      "NextPage": {
        "description": "Relative URL with rel=\"next\" when another page is available.",
        "schema": {
          "type": "string"
        }
      }
    },
    "responses": {
      "Environment": {
        "description": "Environment metadata",
        "content": {
          "application/json": {
            "schema": {
              "allOf": [
                { "$ref": "#/components/schemas/EnvironmentFields" },
                {
                  "properties": {
                    "id": { "type": "string", "format": "uuid" },
                    "archived": { "type": "boolean", "description": "Included when reading or updating by UUID." },
                    "tier": { "type": "string", "enum": ["", "production", "staging", "dev"], "description": "Always a string; empty means unset." }
                  }
                }
              ]
            }
          }
        }
      },
      "AttestationType": {
        "description": "Tenant attestation type",
        "content": {
          "application/json": {
            "schema": {
              "$ref": "#/components/schemas/AttestationType"
            }
          }
        }
      },
      "CollectionPage": {
        "description": "A page of collection items",
        "headers": {
          "Link": {
            "$ref": "#/components/headers/NextPage"
          }
        },
        "content": {
          "application/json": {
            "schema": {
              "type": "array",
              "items": {
                "type": "object"
              }
            }
          }
        }
      },
      "InvalidPage": {
        "description": "Invalid limit or cursor"
      }
    }
  }
}`

func (s *Server) handleSwaggerJSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(SwaggerJSON))
}

func (s *Server) handleSwaggerUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(SwaggerUIHTML))
}
