# Backend API reference

Generated from the application OpenAPI schema through Task 009B. Default prefix is `/api/v1`.

JWT means `Authorization: Bearer <token>`. Admins also have analyst/viewer permissions. Public registration creates viewers only. Producer administration and recovery are local CLI operations, with no HTTP endpoints.

Runtime authorization errors are 401/403, missing records 404, invalid input 422, database failures 503. HTTP exceptions normally use `detail`; storage failures may use the ingestion `error` envelope. OpenAPI does not enumerate every runtime error.

| Method | Path | Security | Request schema | Response schemas |
| --- | --- | --- | --- | --- |
| GET | `/health` | public | none / manual ingestion JSON | JSON object |
| POST | `/api/v1/auth/register` | public | UserRegisterRequest | UserResponse, HTTPValidationError |
| POST | `/api/v1/auth/login` | public | UserLoginRequest | TokenResponse, HTTPValidationError |
| GET | `/api/v1/auth/me` | HTTPBearer | none / manual ingestion JSON | UserResponse |
| GET | `/api/v1/auth/users` | HTTPBearer | none / manual ingestion JSON | UserResponse |
| PATCH | `/api/v1/auth/users/{user_id}/role` | HTTPBearer | UserRoleUpdate | UserResponse, HTTPValidationError |
| POST | `/api/v1/events` | APIKeyHeader | none / manual ingestion JSON | EventIngestResponse, ErrorResponse |
| GET | `/api/v1/events` | HTTPBearer | none / manual ingestion JSON | PaginatedEventListResponse, HTTPValidationError |
| POST | `/api/v1/events/login` | APIKeyHeader | none / manual ingestion JSON | EventIngestResponse, ErrorResponse |
| GET | `/api/v1/authentication-namespaces` | HTTPBearer | none | NamespaceResponse array |
| GET | `/api/v1/events/{event_id}` | HTTPBearer | none / manual ingestion JSON | LoginEventResponse, ErrorResponse, HTTPValidationError |
| GET | `/api/v1/incidents` | HTTPBearer | none / manual ingestion JSON | PaginatedIncidentListResponse, HTTPValidationError |
| GET | `/api/v1/incidents/{incident_id}` | HTTPBearer | none / manual ingestion JSON | IncidentDetailResponse, HTTPValidationError |
| PATCH | `/api/v1/incidents/{incident_id}` | HTTPBearer | IncidentUpdate | IncidentDetailResponse, HTTPValidationError |
| GET | `/api/v1/alerts` | HTTPBearer | none / manual ingestion JSON | PaginatedAlertListResponse, HTTPValidationError |
| GET | `/api/v1/alerts/{alert_id}` | HTTPBearer | none / manual ingestion JSON | AlertDetailResponse, HTTPValidationError |
| PATCH | `/api/v1/alerts/{alert_id}` | HTTPBearer | AlertUpdate | AlertDetailResponse, HTTPValidationError |
| POST | `/api/v1/simulator/generate` | HTTPBearer | SimulatorGenerateRequest | SimulatorGenerateResponse, HTTPValidationError |

## Roles, query parameters and compatibility

- Auth: register/login are public; `/auth/me` requires an active user; user listing and role updates require admin. Role update body is `{ "role": "admin|analyst|viewer" }`; final-admin demotion returns 409. Duplicate registration returns 409.
- Event, incident and alert reads require viewer, analyst or admin. Incident/alert PATCH requires analyst or admin. Incident PATCH accepts status and description; alert PATCH accepts `is_acknowledged: true` and optional `acknowledged_by`. The latter is caller-supplied attribution; audit actor remains the authenticated user. False acknowledgement returns 422.
- Lists return `{total,limit,offset,items}` with default limit 50, maximum 200 and nonnegative offset. Events filter user_id, start_time, end_time, event_type, ip_address and source. Incidents filter user_id, severity, status, min/max_risk_score, start/end_time and include_historical. Alerts filter severity, is_acknowledged, incident_id and include_historical. Details include events or incident as indicated by response schemas.
- `/events` and `/events/login`, including GET routes, are also mounted at root and hidden from OpenAPI. Canonical POST uses strict v1 JSON described in API_CONTRACTS.md; its manually parsed body is absent from OpenAPI. Missing/invalid producer credentials return 401; source mismatch 403; malformed JSON 400; content type 415 on canonical POST; conflict 409; storage 503.
- Event, incident and alert lists accept exact `namespace_id`. Responses add nullable `namespace_id` and `account_id`. Incidents also expose `archive_reason`. Namespace discovery is read-only and protected by operator RBAC. See the [frontend handover](009B_FRONTEND_HANDOVER.md).
- All ingestion routes enforce body size and framing and use a shared producer quota. Oversized requests return 413. Quota exhaustion returns 429 with `Retry-After`. Disabled namespace keys return 401. Cross-namespace ID conflicts do not disclose evidence.
- Login convenience POST maps status, source_ip, device and application. Accepted status values are success, successful, failure and failed. A missing schema_version defaults to 1.0, source to api-login-endpoint, and event_id is generated randomly. Producers needing replay guarantees must supply stable event IDs.
- Simulator generate requires admin. Body fields: scenario, seed=42, optional count/reference_time, ingest=false. Response: scenario, seed, count, ingested, events. Persistence additionally requires development/testing and SIMULATOR_PERSISTENCE_ENABLED=true; otherwise 403. Invalid reference times/counts are not consistently mapped to 422 (known limitation).
- `/health` is public liveness only; it does not check database availability. There is no dedicated recovery/status HTTP route; event detail exposes detection_status. Recovery uses `python -m backend.manage reevaluate-due`.

## Request and response schemas

The following is the OpenAPI component schema snapshot. Passwords are accepted for registration only up to 72 UTF-8 bytes (additional runtime validation).

```json
{
  "AlertDetailResponse": {
    "properties": {
      "account_id": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Account Id"
      },
      "namespace_id": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Namespace Id"
      },
      "alert_id": {
        "type": "string",
        "title": "Alert Id"
      },
      "incident_id": {
        "type": "string",
        "title": "Incident Id"
      },
      "alert_type": {
        "type": "string",
        "title": "Alert Type"
      },
      "severity": {
        "type": "string",
        "enum": [
          "LOW",
          "MEDIUM",
          "HIGH",
          "CRITICAL"
        ],
        "title": "Severity"
      },
      "message": {
        "type": "string",
        "title": "Message"
      },
      "is_acknowledged": {
        "type": "boolean",
        "title": "Is Acknowledged"
      },
      "is_current": {
        "type": "boolean",
        "title": "Is Current",
        "default": true
      },
      "acknowledged_by": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Acknowledged By"
      },
      "acknowledged_at": {
        "anyOf": [
          {
            "type": "string",
            "format": "date-time"
          },
          {
            "type": "null"
          }
        ],
        "title": "Acknowledged At"
      },
      "created_at": {
        "type": "string",
        "format": "date-time",
        "title": "Created At"
      },
      "updated_at": {
        "type": "string",
        "format": "date-time",
        "title": "Updated At"
      },
      "incident": {
        "anyOf": [
          {
            "$ref": "#/components/schemas/IncidentResponse"
          },
          {
            "type": "null"
          }
        ]
      }
    },
    "type": "object",
    "required": [
      "alert_id",
      "incident_id",
      "alert_type",
      "severity",
      "message",
      "is_acknowledged",
      "created_at",
      "updated_at"
    ],
    "title": "AlertDetailResponse"
  },
  "AlertResponse": {
    "properties": {
      "account_id": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Account Id"
      },
      "namespace_id": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Namespace Id"
      },
      "alert_id": {
        "type": "string",
        "title": "Alert Id"
      },
      "incident_id": {
        "type": "string",
        "title": "Incident Id"
      },
      "alert_type": {
        "type": "string",
        "title": "Alert Type"
      },
      "severity": {
        "type": "string",
        "enum": [
          "LOW",
          "MEDIUM",
          "HIGH",
          "CRITICAL"
        ],
        "title": "Severity"
      },
      "message": {
        "type": "string",
        "title": "Message"
      },
      "is_acknowledged": {
        "type": "boolean",
        "title": "Is Acknowledged"
      },
      "is_current": {
        "type": "boolean",
        "title": "Is Current",
        "default": true
      },
      "acknowledged_by": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Acknowledged By"
      },
      "acknowledged_at": {
        "anyOf": [
          {
            "type": "string",
            "format": "date-time"
          },
          {
            "type": "null"
          }
        ],
        "title": "Acknowledged At"
      },
      "created_at": {
        "type": "string",
        "format": "date-time",
        "title": "Created At"
      },
      "updated_at": {
        "type": "string",
        "format": "date-time",
        "title": "Updated At"
      }
    },
    "type": "object",
    "required": [
      "alert_id",
      "incident_id",
      "alert_type",
      "severity",
      "message",
      "is_acknowledged",
      "created_at",
      "updated_at"
    ],
    "title": "AlertResponse"
  },
  "AlertUpdate": {
    "properties": {
      "is_acknowledged": {
        "type": "boolean",
        "title": "Is Acknowledged",
        "default": true
      },
      "acknowledged_by": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Acknowledged By"
      }
    },
    "type": "object",
    "title": "AlertUpdate"
  },
  "ErrorBody": {
    "properties": {
      "code": {
        "type": "string",
        "title": "Code"
      },
      "message": {
        "type": "string",
        "title": "Message"
      },
      "details": {
        "items": {
          "$ref": "#/components/schemas/ErrorDetail"
        },
        "type": "array",
        "title": "Details"
      }
    },
    "type": "object",
    "required": [
      "code",
      "message"
    ],
    "title": "ErrorBody"
  },
  "ErrorDetail": {
    "properties": {
      "field": {
        "type": "string",
        "title": "Field"
      },
      "code": {
        "type": "string",
        "title": "Code"
      }
    },
    "type": "object",
    "required": [
      "field",
      "code"
    ],
    "title": "ErrorDetail"
  },
  "ErrorResponse": {
    "properties": {
      "error": {
        "$ref": "#/components/schemas/ErrorBody"
      }
    },
    "type": "object",
    "required": [
      "error"
    ],
    "title": "ErrorResponse"
  },
  "EventIngestResponse": {
    "properties": {
      "schema_version": {
        "type": "string",
        "title": "Schema Version",
        "default": "1.0"
      },
      "event_id": {
        "type": "string",
        "title": "Event Id"
      },
      "status": {
        "type": "string",
        "enum": [
          "accepted",
          "duplicate"
        ],
        "title": "Status"
      },
      "detection_result": {
        "anyOf": [
          {
            "additionalProperties": true,
            "type": "object"
          },
          {
            "type": "null"
          }
        ],
        "title": "Detection Result"
      }
    },
    "type": "object",
    "required": [
      "event_id",
      "status"
    ],
    "title": "EventIngestResponse"
  },
  "HTTPValidationError": {
    "properties": {
      "detail": {
        "items": {
          "$ref": "#/components/schemas/ValidationError"
        },
        "type": "array",
        "title": "Detail"
      }
    },
    "type": "object",
    "title": "HTTPValidationError"
  },
  "IncidentDetailResponse": {
    "properties": {
      "account_id": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Account Id"
      },
      "namespace_id": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Namespace Id"
      },
      "archive_reason": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Archive Reason"
      },
      "incident_id": {
        "type": "string",
        "title": "Incident Id"
      },
      "evidence_fingerprint": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Evidence Fingerprint"
      },
      "is_current": {
        "type": "boolean",
        "title": "Is Current",
        "default": true
      },
      "superseded_by_id": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Superseded By Id"
      },
      "split_from_id": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Split From Id"
      },
      "evidence_history": {
        "items": {
          "additionalProperties": true,
          "type": "object"
        },
        "type": "array",
        "title": "Evidence History"
      },
      "title": {
        "type": "string",
        "title": "Title"
      },
      "description": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Description"
      },
      "user_id": {
        "type": "string",
        "title": "User Id"
      },
      "incident_type": {
        "type": "string",
        "title": "Incident Type"
      },
      "risk_score": {
        "type": "integer",
        "title": "Risk Score"
      },
      "severity": {
        "type": "string",
        "enum": [
          "LOW",
          "MEDIUM",
          "HIGH",
          "CRITICAL"
        ],
        "title": "Severity"
      },
      "status": {
        "type": "string",
        "enum": [
          "open",
          "investigating",
          "resolved",
          "false_positive"
        ],
        "title": "Status"
      },
      "start_time": {
        "type": "string",
        "format": "date-time",
        "title": "Start Time"
      },
      "end_time": {
        "type": "string",
        "format": "date-time",
        "title": "End Time"
      },
      "signals": {
        "items": {
          "type": "string"
        },
        "type": "array",
        "title": "Signals"
      },
      "explanations": {
        "items": {
          "type": "string"
        },
        "type": "array",
        "title": "Explanations"
      },
      "scorer_version": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Scorer Version"
      },
      "created_at": {
        "type": "string",
        "format": "date-time",
        "title": "Created At"
      },
      "updated_at": {
        "type": "string",
        "format": "date-time",
        "title": "Updated At"
      },
      "events": {
        "items": {
          "$ref": "#/components/schemas/LoginEventResponse"
        },
        "type": "array",
        "title": "Events"
      }
    },
    "type": "object",
    "required": [
      "incident_id",
      "title",
      "user_id",
      "incident_type",
      "risk_score",
      "severity",
      "status",
      "start_time",
      "end_time",
      "created_at",
      "updated_at"
    ],
    "title": "IncidentDetailResponse"
  },
  "IncidentResponse": {
    "properties": {
      "account_id": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Account Id"
      },
      "namespace_id": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Namespace Id"
      },
      "archive_reason": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Archive Reason"
      },
      "incident_id": {
        "type": "string",
        "title": "Incident Id"
      },
      "evidence_fingerprint": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Evidence Fingerprint"
      },
      "is_current": {
        "type": "boolean",
        "title": "Is Current",
        "default": true
      },
      "superseded_by_id": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Superseded By Id"
      },
      "split_from_id": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Split From Id"
      },
      "evidence_history": {
        "items": {
          "additionalProperties": true,
          "type": "object"
        },
        "type": "array",
        "title": "Evidence History"
      },
      "title": {
        "type": "string",
        "title": "Title"
      },
      "description": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Description"
      },
      "user_id": {
        "type": "string",
        "title": "User Id"
      },
      "incident_type": {
        "type": "string",
        "title": "Incident Type"
      },
      "risk_score": {
        "type": "integer",
        "title": "Risk Score"
      },
      "severity": {
        "type": "string",
        "enum": [
          "LOW",
          "MEDIUM",
          "HIGH",
          "CRITICAL"
        ],
        "title": "Severity"
      },
      "status": {
        "type": "string",
        "enum": [
          "open",
          "investigating",
          "resolved",
          "false_positive"
        ],
        "title": "Status"
      },
      "start_time": {
        "type": "string",
        "format": "date-time",
        "title": "Start Time"
      },
      "end_time": {
        "type": "string",
        "format": "date-time",
        "title": "End Time"
      },
      "signals": {
        "items": {
          "type": "string"
        },
        "type": "array",
        "title": "Signals"
      },
      "explanations": {
        "items": {
          "type": "string"
        },
        "type": "array",
        "title": "Explanations"
      },
      "scorer_version": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Scorer Version"
      },
      "created_at": {
        "type": "string",
        "format": "date-time",
        "title": "Created At"
      },
      "updated_at": {
        "type": "string",
        "format": "date-time",
        "title": "Updated At"
      }
    },
    "type": "object",
    "required": [
      "incident_id",
      "title",
      "user_id",
      "incident_type",
      "risk_score",
      "severity",
      "status",
      "start_time",
      "end_time",
      "created_at",
      "updated_at"
    ],
    "title": "IncidentResponse"
  },
  "IncidentUpdate": {
    "properties": {
      "status": {
        "anyOf": [
          {
            "type": "string",
            "enum": [
              "open",
              "investigating",
              "resolved",
              "false_positive"
            ]
          },
          {
            "type": "null"
          }
        ],
        "title": "Status"
      },
      "description": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Description"
      }
    },
    "type": "object",
    "title": "IncidentUpdate"
  },
  "LoginEventResponse": {
    "properties": {
      "account_id": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Account Id"
      },
      "namespace_id": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Namespace Id"
      },
      "event_id": {
        "type": "string",
        "title": "Event Id"
      },
      "user_id": {
        "type": "string",
        "title": "User Id"
      },
      "timestamp": {
        "type": "string",
        "format": "date-time",
        "title": "Timestamp"
      },
      "event_type": {
        "type": "string",
        "title": "Event Type"
      },
      "source": {
        "type": "string",
        "title": "Source"
      },
      "ip_address": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Ip Address"
      },
      "device_id": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Device Id"
      },
      "failure_reason": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Failure Reason"
      },
      "detection_status": {
        "type": "string",
        "title": "Detection Status"
      },
      "detection_result": {
        "anyOf": [
          {
            "additionalProperties": true,
            "type": "object"
          },
          {
            "type": "null"
          }
        ],
        "title": "Detection Result"
      },
      "created_at": {
        "type": "string",
        "format": "date-time",
        "title": "Created At"
      }
    },
    "type": "object",
    "required": [
      "event_id",
      "user_id",
      "timestamp",
      "event_type",
      "source",
      "detection_status",
      "created_at"
    ],
    "title": "LoginEventResponse"
  },
  "NamespaceResponse": {
    "properties": {
      "id": {
        "type": "string",
        "title": "Id"
      },
      "slug": {
        "type": "string",
        "title": "Slug"
      },
      "name": {
        "type": "string",
        "title": "Name"
      },
      "kind": {
        "type": "string",
        "title": "Kind"
      },
      "is_active": {
        "type": "boolean",
        "title": "Is Active"
      }
    },
    "type": "object",
    "required": [
      "id",
      "slug",
      "name",
      "kind",
      "is_active"
    ],
    "title": "NamespaceResponse"
  },
  "PaginatedAlertListResponse": {
    "properties": {
      "total": {
        "type": "integer",
        "title": "Total"
      },
      "limit": {
        "type": "integer",
        "title": "Limit"
      },
      "offset": {
        "type": "integer",
        "title": "Offset"
      },
      "items": {
        "items": {
          "$ref": "#/components/schemas/AlertResponse"
        },
        "type": "array",
        "title": "Items"
      }
    },
    "type": "object",
    "required": [
      "total",
      "limit",
      "offset",
      "items"
    ],
    "title": "PaginatedAlertListResponse"
  },
  "PaginatedEventListResponse": {
    "properties": {
      "total": {
        "type": "integer",
        "title": "Total"
      },
      "limit": {
        "type": "integer",
        "title": "Limit"
      },
      "offset": {
        "type": "integer",
        "title": "Offset"
      },
      "items": {
        "items": {
          "$ref": "#/components/schemas/LoginEventResponse"
        },
        "type": "array",
        "title": "Items"
      }
    },
    "type": "object",
    "required": [
      "total",
      "limit",
      "offset",
      "items"
    ],
    "title": "PaginatedEventListResponse"
  },
  "PaginatedIncidentListResponse": {
    "properties": {
      "total": {
        "type": "integer",
        "title": "Total"
      },
      "limit": {
        "type": "integer",
        "title": "Limit"
      },
      "offset": {
        "type": "integer",
        "title": "Offset"
      },
      "items": {
        "items": {
          "$ref": "#/components/schemas/IncidentResponse"
        },
        "type": "array",
        "title": "Items"
      }
    },
    "type": "object",
    "required": [
      "total",
      "limit",
      "offset",
      "items"
    ],
    "title": "PaginatedIncidentListResponse"
  },
  "SimulatorGenerateRequest": {
    "properties": {
      "scenario": {
        "type": "string",
        "enum": [
          "normal_activity",
          "failed_login_burst",
          "unfamiliar_device",
          "unfamiliar_ip"
        ],
        "title": "Scenario"
      },
      "seed": {
        "type": "integer",
        "title": "Seed",
        "default": 42
      },
      "count": {
        "anyOf": [
          {
            "type": "integer"
          },
          {
            "type": "null"
          }
        ],
        "title": "Count"
      },
      "reference_time": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Reference Time"
      },
      "ingest": {
        "type": "boolean",
        "title": "Ingest",
        "description": "Whether to automatically store generated events in the database",
        "default": false
      }
    },
    "type": "object",
    "required": [
      "scenario"
    ],
    "title": "SimulatorGenerateRequest"
  },
  "SimulatorGenerateResponse": {
    "properties": {
      "scenario": {
        "type": "string",
        "title": "Scenario"
      },
      "seed": {
        "type": "integer",
        "title": "Seed"
      },
      "count": {
        "type": "integer",
        "title": "Count"
      },
      "ingested": {
        "type": "boolean",
        "title": "Ingested"
      },
      "events": {
        "items": {
          "additionalProperties": {
            "type": "string"
          },
          "type": "object"
        },
        "type": "array",
        "title": "Events"
      }
    },
    "type": "object",
    "required": [
      "scenario",
      "seed",
      "count",
      "ingested",
      "events"
    ],
    "title": "SimulatorGenerateResponse"
  },
  "TokenResponse": {
    "properties": {
      "access_token": {
        "type": "string",
        "title": "Access Token"
      },
      "token_type": {
        "type": "string",
        "title": "Token Type",
        "default": "bearer"
      },
      "username": {
        "type": "string",
        "title": "Username"
      },
      "user_id": {
        "type": "string",
        "title": "User Id"
      },
      "role": {
        "type": "string",
        "enum": [
          "admin",
          "analyst",
          "viewer"
        ],
        "title": "Role"
      }
    },
    "type": "object",
    "required": [
      "access_token",
      "username",
      "user_id",
      "role"
    ],
    "title": "TokenResponse"
  },
  "UserLoginRequest": {
    "properties": {
      "username": {
        "type": "string",
        "title": "Username"
      },
      "password": {
        "type": "string",
        "title": "Password"
      }
    },
    "type": "object",
    "required": [
      "username",
      "password"
    ],
    "title": "UserLoginRequest"
  },
  "UserRegisterRequest": {
    "properties": {
      "username": {
        "type": "string",
        "maxLength": 64,
        "minLength": 3,
        "title": "Username"
      },
      "email": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Email"
      },
      "password": {
        "type": "string",
        "maxLength": 128,
        "minLength": 8,
        "title": "Password"
      }
    },
    "additionalProperties": false,
    "type": "object",
    "required": [
      "username",
      "password"
    ],
    "title": "UserRegisterRequest"
  },
  "UserResponse": {
    "properties": {
      "id": {
        "type": "string",
        "title": "Id"
      },
      "username": {
        "type": "string",
        "title": "Username"
      },
      "email": {
        "anyOf": [
          {
            "type": "string"
          },
          {
            "type": "null"
          }
        ],
        "title": "Email"
      },
      "role": {
        "type": "string",
        "enum": [
          "admin",
          "analyst",
          "viewer"
        ],
        "title": "Role"
      },
      "account_status": {
        "type": "string",
        "enum": [
          "active",
          "suspended",
          "disabled"
        ],
        "title": "Account Status"
      },
      "created_at": {
        "type": "string",
        "format": "date-time",
        "title": "Created At"
      }
    },
    "type": "object",
    "required": [
      "id",
      "username",
      "role",
      "account_status",
      "created_at"
    ],
    "title": "UserResponse"
  },
  "UserRoleUpdate": {
    "properties": {
      "role": {
        "type": "string",
        "enum": [
          "admin",
          "analyst",
          "viewer"
        ],
        "title": "Role"
      }
    },
    "additionalProperties": false,
    "type": "object",
    "required": [
      "role"
    ],
    "title": "UserRoleUpdate"
  },
  "ValidationError": {
    "properties": {
      "loc": {
        "items": {
          "anyOf": [
            {
              "type": "string"
            },
            {
              "type": "integer"
            }
          ]
        },
        "type": "array",
        "title": "Location"
      },
      "msg": {
        "type": "string",
        "title": "Message"
      },
      "type": {
        "type": "string",
        "title": "Error Type"
      },
      "input": {
        "title": "Input"
      },
      "ctx": {
        "type": "object",
        "title": "Context"
      }
    },
    "type": "object",
    "required": [
      "loc",
      "msg",
      "type"
    ],
    "title": "ValidationError"
  }
}
```
