#pragma once
#include <map>
#include <string>
#include <nlohmann/json.hpp>
namespace devour::client::ruleset_detail {
inline const std::map<std::string,nlohmann::json>& schemas() {
static const std::map<std::string,nlohmann::json> result{
{"ruleset-daily.schema.json",nlohmann::json::parse(R"SCHEMA({
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Three-authority ruleset daily contract",
  "oneOf": [
    {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "kind": {
          "const": "devour-ruleset-static-release"
        },
        "schema": {
          "const": 1
        },
        "audience": {
          "const": "devour"
        },
        "version": {
          "type": "integer",
          "minimum": 1,
          "maximum": 9007199254740991
        },
        "source_revision": {
          "type": "integer",
          "minimum": 1,
          "maximum": 9007199254740991
        },
        "source_publication_version": {
          "type": "integer",
          "minimum": 1,
          "maximum": 9007199254740991
        },
        "issued_at": {
          "type": "string",
          "format": "date-time",
          "pattern": "^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ$"
        },
        "expires_at": {
          "type": "string",
          "format": "date-time",
          "pattern": "^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ$"
        },
        "signature": {
          "type": "object",
          "additionalProperties": false,
          "properties": {
            "alg": {
              "const": "ed25519"
            },
            "canonicalization": {
              "const": "devour-json-v1"
            },
            "key_id": {
              "type": "string",
              "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$"
            },
            "value": {
              "type": "string",
              "pattern": "^[A-Za-z0-9+/]{86}==$"
            }
          },
          "required": [
            "alg",
            "canonicalization",
            "key_id",
            "value"
          ]
        },
        "source_checked_at": {
          "type": "string",
          "format": "date-time",
          "pattern": "^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ$"
        },
        "artifacts": {
          "type": "array",
          "minItems": 1,
          "maxItems": 1,
          "items": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
              "sha256": {
                "type": "string",
                "pattern": "^[0-9a-f]{64}$"
              },
              "size": {
                "type": "integer",
                "minimum": 1,
                "maximum": 16777216
              },
              "path": {
                "type": "string",
                "pattern": "^/ruleset-assets/[0-9a-f]{64}$"
              }
            },
            "required": [
              "sha256",
              "size",
              "path"
            ]
          }
        },
        "content_sha256": {
          "type": "string",
          "pattern": "^[0-9a-f]{64}$"
        },
        "learned_authority": {
          "type": "object",
          "additionalProperties": false,
          "properties": {
            "keys": {
              "type": "object",
              "minProperties": 1,
              "maxProperties": 8,
              "propertyNames": {
                "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$"
              },
              "additionalProperties": {
                "type": "string",
                "pattern": "^[0-9a-f]{64}$"
              }
            },
            "max_validity_s": {
              "type": "integer",
              "minimum": 1,
              "maximum": 86400
            },
            "max_export_skew_s": {
              "type": "integer",
              "minimum": 0,
              "maximum": 900
            },
            "max_shrink_percent": {
              "type": "integer",
              "minimum": 0,
              "maximum": 5
            }
          },
          "required": [
            "keys",
            "max_validity_s",
            "max_export_skew_s",
            "max_shrink_percent"
          ]
        },
        "fleet_inventory_sha256": {
          "type": "string",
          "pattern": "^[0-9a-f]{64}$"
        },
        "fleet_snapshot_sha256": {
          "type": "string",
          "pattern": "^[0-9a-f]{64}$"
        }
      },
      "required": [
        "kind",
        "schema",
        "audience",
        "version",
        "source_revision",
        "source_publication_version",
        "issued_at",
        "expires_at",
        "signature",
        "source_checked_at",
        "artifacts",
        "content_sha256",
        "learned_authority",
        "fleet_inventory_sha256",
        "fleet_snapshot_sha256"
      ]
    },
    {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "kind": {
          "const": "devour-ruleset-learned-release"
        },
        "schema": {
          "const": 1
        },
        "audience": {
          "const": "devour"
        },
        "version": {
          "type": "integer",
          "minimum": 1,
          "maximum": 9007199254740991
        },
        "source_revision": {
          "type": "integer",
          "minimum": 1,
          "maximum": 9007199254740991
        },
        "source_publication_version": {
          "type": "integer",
          "minimum": 1,
          "maximum": 9007199254740991
        },
        "issued_at": {
          "type": "string",
          "format": "date-time",
          "pattern": "^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ$"
        },
        "expires_at": {
          "type": "string",
          "format": "date-time",
          "pattern": "^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ$"
        },
        "signature": {
          "type": "object",
          "additionalProperties": false,
          "properties": {
            "alg": {
              "const": "ed25519"
            },
            "canonicalization": {
              "const": "devour-json-v1"
            },
            "key_id": {
              "type": "string",
              "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$"
            },
            "value": {
              "type": "string",
              "pattern": "^[A-Za-z0-9+/]{86}==$"
            }
          },
          "required": [
            "alg",
            "canonicalization",
            "key_id",
            "value"
          ]
        },
        "source_checked_at": {
          "type": "string",
          "format": "date-time",
          "pattern": "^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ$"
        },
        "artifacts": {
          "type": "array",
          "minItems": 1,
          "maxItems": 1,
          "items": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
              "sha256": {
                "type": "string",
                "pattern": "^[0-9a-f]{64}$"
              },
              "size": {
                "type": "integer",
                "minimum": 1,
                "maximum": 2097152
              },
              "path": {
                "type": "string",
                "pattern": "^/ruleset-assets/[0-9a-f]{64}$"
              }
            },
            "required": [
              "sha256",
              "size",
              "path"
            ]
          }
        },
        "master": {
          "type": "object",
          "additionalProperties": false,
          "properties": {
            "sha256": {
              "type": "string",
              "pattern": "^[0-9a-f]{64}$"
            },
            "version": {
              "type": "integer",
              "minimum": 1,
              "maximum": 9007199254740991
            },
            "content_sha256": {
              "type": "string",
              "pattern": "^[0-9a-f]{64}$"
            }
          },
          "required": [
            "sha256",
            "version",
            "content_sha256"
          ]
        },
        "exported_at": {
          "type": "string",
          "format": "date-time",
          "pattern": "^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ$"
        },
        "latest_exported_at": {
          "type": "string",
          "format": "date-time",
          "pattern": "^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ$"
        },
        "records": {
          "type": "integer",
          "minimum": 0,
          "maximum": 100000
        },
        "inventory_sha256": {
          "type": "string",
          "pattern": "^[0-9a-f]{64}$"
        }
      },
      "required": [
        "kind",
        "schema",
        "audience",
        "version",
        "source_revision",
        "source_publication_version",
        "issued_at",
        "expires_at",
        "signature",
        "source_checked_at",
        "artifacts",
        "master",
        "exported_at",
        "latest_exported_at",
        "records",
        "inventory_sha256"
      ]
    },
    {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "kind": {
          "enum": [
            "devour-ruleset-daily",
            "devour-ruleset-daily-blocked-only"
          ]
        },
        "schema": {
          "const": 1
        },
        "audience": {
          "const": "devour"
        },
        "version": {
          "type": "integer",
          "minimum": 1,
          "maximum": 9007199254740991
        },
        "source_revision": {
          "type": "integer",
          "minimum": 1,
          "maximum": 9007199254740991
        },
        "source_publication_version": {
          "type": "integer",
          "minimum": 1,
          "maximum": 9007199254740991
        },
        "issued_at": {
          "type": "string",
          "format": "date-time",
          "pattern": "^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ$"
        },
        "expires_at": {
          "type": "string",
          "format": "date-time",
          "pattern": "^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ$"
        },
        "signature": {
          "type": "object",
          "additionalProperties": false,
          "properties": {
            "alg": {
              "const": "ed25519"
            },
            "canonicalization": {
              "const": "devour-json-v1"
            },
            "key_id": {
              "type": "string",
              "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$"
            },
            "value": {
              "type": "string",
              "pattern": "^[A-Za-z0-9+/]{86}==$"
            }
          },
          "required": [
            "alg",
            "canonicalization",
            "key_id",
            "value"
          ]
        },
        "name": {
          "enum": [
            "ru-direct",
            "blocked-only"
          ]
        },
        "master": {
          "type": "object",
          "additionalProperties": false,
          "properties": {
            "sha256": {
              "type": "string",
              "pattern": "^[0-9a-f]{64}$"
            },
            "size": {
              "type": "integer",
              "minimum": 1,
              "maximum": 65536
            },
            "path": {
              "type": "string",
              "pattern": "^/ruleset-assets/[0-9a-f]{64}$"
            }
          },
          "required": [
            "sha256",
            "size",
            "path"
          ]
        },
        "learned": {
          "type": "object",
          "additionalProperties": false,
          "properties": {
            "sha256": {
              "type": "string",
              "pattern": "^[0-9a-f]{64}$"
            },
            "size": {
              "type": "integer",
              "minimum": 1,
              "maximum": 65536
            },
            "path": {
              "type": "string",
              "pattern": "^/ruleset-assets/[0-9a-f]{64}$"
            }
          },
          "required": [
            "sha256",
            "size",
            "path"
          ]
        },
        "composite_sha256": {
          "type": "string",
          "pattern": "^[0-9a-f]{64}$"
        },
        "required_capabilities": {
          "const": [
            "ruleset-daily-learned-v1",
            "ruleset-learned-ip-v1",
            "ruleset-ports-v1"
          ]
        },
        "last_known_good_max_s": {
          "const": 86400
        },
        "master_version": {
          "type": "integer",
          "minimum": 1,
          "maximum": 9007199254740991
        },
        "learned_version": {
          "type": "integer",
          "minimum": 1,
          "maximum": 9007199254740991
        }
      },
      "required": [
        "kind",
        "schema",
        "audience",
        "version",
        "source_revision",
        "source_publication_version",
        "issued_at",
        "expires_at",
        "signature",
        "name",
        "master",
        "learned",
        "composite_sha256",
        "required_capabilities",
        "last_known_good_max_s",
        "master_version",
        "learned_version"
      ]
    }
  ]
}
)SCHEMA")},
{"ruleset-learned-ip-shard.schema.json",nlohmann::json::parse(R"SCHEMA({
  "$id": "https://contracts.devour.example/v1/ruleset-learned-ip-shard.schema.json",
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "additionalProperties": false,
  "properties": {
    "expires_at": {
      "description": "Earliest export plus configured validity (maximum 86400 seconds). Every observed member stays VPN until this absolute deadline; missing or expired shard requires full tunnel.",
      "format": "date-time",
      "type": "string"
    },
    "exported_at": {
      "description": "Earliest controller export time across all boxes; per-member ipset timeouts are private audit data only.",
      "format": "date-time",
      "type": "string"
    },
    "records": {
      "items": {
        "additionalProperties": false,
        "properties": {
          "category": {
            "const": "blocked_via_vpn"
          },
          "match_type": {
            "const": "learned_ip"
          },
          "value": {
            "maxLength": 49,
            "pattern": "^[0-9a-f:.]+/[0-9]{1,3}$",
            "type": "string"
          }
        },
        "required": [
          "category",
          "match_type",
          "value"
        ],
        "type": "object"
      },
      "maxItems": 100000,
      "type": "array",
      "uniqueItems": true
    },
    "schema": {
      "const": 1,
      "type": "integer"
    },
    "semantics_version": {
      "const": 1,
      "type": "integer"
    },
    "synthetic": {
      "type": "boolean"
    }
  },
  "required": [
    "schema",
    "semantics_version",
    "synthetic",
    "exported_at",
    "expires_at",
    "records"
  ],
  "type": "object"
}
)SCHEMA")},
{"ruleset-port-shard.schema.json",nlohmann::json::parse(R"SCHEMA({
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "urn:devour:ruleset-port-shard:v1",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema", "semantics_version", "synthetic", "records"],
  "properties": {
    "schema": {"const": 1},
    "semantics_version": {"const": 1},
    "synthetic": {"type": "boolean"},
    "records": {
      "type": "array", "minItems": 1, "maxItems": 200000, "uniqueItems": true,
      "items": {
        "type": "object", "additionalProperties": false,
        "required": ["category", "proto", "port"],
        "properties": {
          "category": {"const": "via_vpn_ports"},
          "proto": {"type": "string", "enum": ["tcp", "udp"]},
          "port": {"type": "integer", "minimum": 1, "maximum": 65535}
        }
      }
    }
  }
}
)SCHEMA")},
{"ruleset-release.schema.json",nlohmann::json::parse(R"SCHEMA({
  "$id": "https://contracts.devour.example/v1/ruleset-release.schema.json",
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "additionalProperties": false,
  "allOf": [
    {
      "if": {
        "allOf": [
          {
            "not": {
              "required": [
                "via_vpn_ports"
              ]
            }
          },
          {
            "not": {
              "required": [
                "learned_ip"
              ]
            }
          }
        ]
      },
      "then": {
        "not": {
          "required": [
            "required_capabilities"
          ]
        },
        "properties": {
          "minimum_consumer_contract": {
            "const": "ruleset-v1"
          }
        }
      }
    },
    {
      "if": {
        "allOf": [
          {
            "required": [
              "via_vpn_ports"
            ]
          },
          {
            "not": {
              "required": [
                "learned_ip"
              ]
            }
          }
        ]
      },
      "then": {
        "properties": {
          "minimum_consumer_contract": {
            "const": "ruleset-v1-ports"
          },
          "required_capabilities": {
            "const": [
              "ruleset-ports-v1"
            ]
          }
        },
        "required": [
          "required_capabilities"
        ]
      }
    },
    {
      "if": {
        "allOf": [
          {
            "not": {
              "required": [
                "via_vpn_ports"
              ]
            }
          },
          {
            "required": [
              "learned_ip"
            ]
          }
        ]
      },
      "then": {
        "properties": {
          "minimum_consumer_contract": {
            "const": "ruleset-v1-learned"
          },
          "required_capabilities": {
            "const": [
              "ruleset-learned-ip-v1"
            ]
          }
        },
        "required": [
          "required_capabilities"
        ]
      }
    },
    {
      "if": {
        "allOf": [
          {
            "required": [
              "via_vpn_ports"
            ]
          },
          {
            "required": [
              "learned_ip"
            ]
          }
        ]
      },
      "then": {
        "properties": {
          "minimum_consumer_contract": {
            "const": "ruleset-v1-learned-ports"
          },
          "required_capabilities": {
            "const": [
              "ruleset-learned-ip-v1",
              "ruleset-ports-v1"
            ]
          }
        },
        "required": [
          "required_capabilities"
        ]
      }
    },
    {
      "if": {
        "required": [
          "required_capabilities"
        ]
      },
      "then": {
        "anyOf": [
          {
            "required": [
              "via_vpn_ports"
            ]
          },
          {
            "required": [
              "learned_ip"
            ]
          }
        ]
      }
    }
  ],
  "dependentRequired": {
    "learned_ip": [
      "required_capabilities",
      "minimum_consumer_contract"
    ],
    "via_vpn_ports": [
      "required_capabilities"
    ]
  },
  "description": "Phase 1 contract. Semantic, signature, hash and time checks also require client_api.rulesets; synthetic is never production authority.",
  "properties": {
    "artifacts": {
      "items": {
        "additionalProperties": false,
        "allOf": [
          {
            "if": {
              "properties": {
                "format": {
                  "const": "devour-rules-own-data-v1"
                }
              }
            },
            "then": {
              "properties": {
                "size": {
                  "maximum": 65536,
                  "minimum": 1,
                  "type": "integer"
                }
              }
            }
          }
        ],
        "properties": {
          "format": {
            "enum": [
              "devour-rules-shard-v1",
              "devour-rules-own-data-v1",
              "devour-rule-ports-shard-v1",
              "devour-rules-learned-ip-v1"
            ]
          },
          "path": {
            "pattern": "^/ruleset-assets/[0-9a-f]{64}$",
            "type": "string"
          },
          "required": {
            "const": true
          },
          "sha256": {
            "pattern": "^[0-9a-f]{64}$",
            "type": "string"
          },
          "size": {
            "maximum": 4194304,
            "minimum": 1,
            "type": "integer"
          }
        },
        "required": [
          "sha256",
          "size",
          "format",
          "required",
          "path"
        ],
        "type": "object"
      },
      "maxItems": 16,
      "minItems": 2,
      "type": "array",
      "uniqueItems": true
    },
    "audience": {
      "const": "devour"
    },
    "categories": {
      "additionalProperties": false,
      "properties": {
        "blocked_via_vpn": {
          "additionalProperties": false,
          "properties": {
            "artifacts": {
              "items": {
                "pattern": "^[0-9a-f]{64}$",
                "type": "string"
              },
              "maxItems": 16,
              "minItems": 0,
              "type": "array",
              "uniqueItems": true
            },
            "records": {
              "maximum": 200000,
              "minimum": 0,
              "type": "integer"
            }
          },
          "required": [
            "records",
            "artifacts"
          ],
          "type": "object"
        },
        "never_direct": {
          "additionalProperties": false,
          "properties": {
            "artifacts": {
              "items": {
                "pattern": "^[0-9a-f]{64}$",
                "type": "string"
              },
              "maxItems": 16,
              "minItems": 0,
              "type": "array",
              "uniqueItems": true
            },
            "records": {
              "maximum": 200000,
              "minimum": 0,
              "type": "integer"
            }
          },
          "required": [
            "records",
            "artifacts"
          ],
          "type": "object"
        }
      },
      "required": [
        "never_direct",
        "blocked_via_vpn"
      ],
      "type": "object"
    },
    "content_created_at": {
      "format": "date-time",
      "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$",
      "type": "string"
    },
    "expires_at": {
      "format": "date-time",
      "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$",
      "type": "string"
    },
    "issued_at": {
      "format": "date-time",
      "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$",
      "type": "string"
    },
    "kind": {
      "const": "devour-ruleset-release"
    },
    "learned_ip": {
      "additionalProperties": false,
      "properties": {
        "artifacts": {
          "items": {
            "pattern": "^[0-9a-f]{64}$",
            "type": "string"
          },
          "maxItems": 1,
          "minItems": 1,
          "type": "array"
        },
        "expires_at": {
          "description": "Earliest export plus configured validity (maximum 86400 seconds). Every observed member stays VPN until this absolute deadline; missing or expired shard requires full tunnel.",
          "format": "date-time",
          "type": "string"
        },
        "exported_at": {
          "description": "Earliest controller export time across all boxes; per-member ipset timeouts are private audit data only.",
          "format": "date-time",
          "type": "string"
        },
        "records": {
          "maximum": 100000,
          "minimum": 0,
          "type": "integer"
        }
      },
      "required": [
        "records",
        "artifacts",
        "exported_at",
        "expires_at"
      ],
      "type": "object"
    },
    "minimum_consumer_contract": {
      "enum": [
        "ruleset-v1",
        "ruleset-v1-ports",
        "ruleset-v1-learned",
        "ruleset-v1-learned-ports"
      ]
    },
    "own_data_artifact": {
      "pattern": "^[0-9a-f]{64}$",
      "type": "string"
    },
    "required_capabilities": {
      "items": {
        "enum": [
          "ruleset-ports-v1",
          "ruleset-learned-ip-v1"
        ]
      },
      "maxItems": 2,
      "minItems": 1,
      "type": "array",
      "uniqueItems": true
    },
    "ruleset_generation": {
      "pattern": "^[0-9a-f]{64}$",
      "type": "string"
    },
    "ruleset_sha256": {
      "pattern": "^[0-9a-f]{64}$",
      "type": "string"
    },
    "schema": {
      "const": 1,
      "type": "integer"
    },
    "semantics_version": {
      "const": 1,
      "type": "integer"
    },
    "signature": {
      "additionalProperties": false,
      "properties": {
        "alg": {
          "const": "ed25519"
        },
        "canonicalization": {
          "const": "devour-json-v1"
        },
        "key_id": {
          "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$",
          "type": "string"
        },
        "value": {
          "pattern": "^[A-Za-z0-9+/]{86}==$",
          "type": "string"
        }
      },
      "required": [
        "alg",
        "canonicalization",
        "key_id",
        "value"
      ],
      "type": "object"
    },
    "source_checked_at": {
      "format": "date-time",
      "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$",
      "type": "string"
    },
    "source_publication_version": {
      "maximum": 9007199254740991,
      "minimum": 1,
      "type": "integer"
    },
    "source_revision": {
      "maximum": 9007199254740991,
      "minimum": 1,
      "type": "integer"
    },
    "synthetic": {
      "type": "boolean"
    },
    "version": {
      "maximum": 9007199254740991,
      "minimum": 1,
      "type": "integer"
    },
    "via_vpn_ports": {
      "additionalProperties": false,
      "properties": {
        "artifacts": {
          "items": {
            "pattern": "^[0-9a-f]{64}$",
            "type": "string"
          },
          "maxItems": 16,
          "minItems": 0,
          "type": "array",
          "uniqueItems": true
        },
        "records": {
          "maximum": 200000,
          "minimum": 1,
          "type": "integer"
        }
      },
      "required": [
        "records",
        "artifacts"
      ],
      "type": "object"
    }
  },
  "required": [
    "schema",
    "audience",
    "version",
    "source_revision",
    "source_publication_version",
    "issued_at",
    "expires_at",
    "signature",
    "semantics_version",
    "synthetic",
    "ruleset_generation",
    "ruleset_sha256",
    "categories",
    "artifacts",
    "own_data_artifact",
    "content_created_at",
    "source_checked_at",
    "minimum_consumer_contract",
    "kind"
  ],
  "title": "Signed ruleset master release schema 1",
  "type": "object"
}
)SCHEMA")},
{"ruleset-stop.schema.json",nlohmann::json::parse(R"SCHEMA({
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Devour ruleset stop v1",
  "type": "object",
  "additionalProperties": false,
  "required": ["kind", "schema", "audience", "version", "source_revision", "source_publication_version", "issued_at", "expires_at", "names", "stopped", "reason", "signature"],
  "properties": {
    "kind": {"const": "devour-ruleset-stop"},
    "schema": {"const": 1},
    "audience": {"const": "devour"},
    "version": {"type": "integer", "minimum": 1, "maximum": 9007199254740991},
    "source_revision": {"type": "integer", "minimum": 0, "maximum": 9007199254740991},
    "source_publication_version": {"type": "integer", "minimum": 0, "maximum": 9007199254740991},
    "issued_at": {"type": "string", "format": "date-time", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"},
    "expires_at": {"type": "string", "format": "date-time", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"},
    "names": {"type": "array", "minItems": 2, "maxItems": 2, "uniqueItems": true, "items": {"enum": ["blocked-only", "ru-direct"]}},
    "stopped": {"type": "boolean"},
    "reason": {"enum": ["operator_stop", "running"]},
    "signature": {
      "type": "object", "additionalProperties": false,
      "required": ["alg", "canonicalization", "key_id", "value"],
      "properties": {
        "alg": {"const": "ed25519"}, "canonicalization": {"const": "devour-json-v1"},
        "key_id": {"type": "string", "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$"},
        "value": {"type": "string", "minLength": 88, "maxLength": 88}
      }
    }
  }
}
)SCHEMA")},
{"ruleset.schema.json",nlohmann::json::parse(R"SCHEMA({
  "$id": "https://contracts.devour.example/v1/ruleset.schema.json",
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "additionalProperties": false,
  "allOf": [
    {
      "if": {
        "properties": {
          "name": {
            "const": "ru-direct"
          }
        }
      },
      "then": {
        "properties": {
          "default_action": {
            "const": "direct"
          },
          "kind": {
            "const": "devour-ruleset-ru-direct"
          },
          "preset": {
            "const": "ru-direct"
          }
        }
      }
    },
    {
      "if": {
        "properties": {
          "name": {
            "const": "blocked-only"
          }
        }
      },
      "then": {
        "properties": {
          "default_action": {
            "const": "direct"
          },
          "kind": {
            "const": "devour-ruleset-blocked-only"
          },
          "preset": {
            "const": "blocked-only"
          }
        }
      }
    },
    {
      "if": {
        "allOf": [
          {
            "not": {
              "required": [
                "via_vpn_ports"
              ]
            }
          },
          {
            "not": {
              "required": [
                "learned_ip"
              ]
            }
          }
        ]
      },
      "then": {
        "not": {
          "required": [
            "required_capabilities"
          ]
        },
        "properties": {
          "minimum_consumer_contract": {
            "const": "ruleset-v1"
          }
        }
      }
    },
    {
      "if": {
        "allOf": [
          {
            "required": [
              "via_vpn_ports"
            ]
          },
          {
            "not": {
              "required": [
                "learned_ip"
              ]
            }
          }
        ]
      },
      "then": {
        "properties": {
          "minimum_consumer_contract": {
            "const": "ruleset-v1-ports"
          },
          "required_capabilities": {
            "const": [
              "ruleset-ports-v1"
            ]
          }
        },
        "required": [
          "required_capabilities"
        ]
      }
    },
    {
      "if": {
        "allOf": [
          {
            "not": {
              "required": [
                "via_vpn_ports"
              ]
            }
          },
          {
            "required": [
              "learned_ip"
            ]
          }
        ]
      },
      "then": {
        "properties": {
          "minimum_consumer_contract": {
            "const": "ruleset-v1-learned"
          },
          "required_capabilities": {
            "const": [
              "ruleset-learned-ip-v1"
            ]
          }
        },
        "required": [
          "required_capabilities"
        ]
      }
    },
    {
      "if": {
        "allOf": [
          {
            "required": [
              "via_vpn_ports"
            ]
          },
          {
            "required": [
              "learned_ip"
            ]
          }
        ]
      },
      "then": {
        "properties": {
          "minimum_consumer_contract": {
            "const": "ruleset-v1-learned-ports"
          },
          "required_capabilities": {
            "const": [
              "ruleset-learned-ip-v1",
              "ruleset-ports-v1"
            ]
          }
        },
        "required": [
          "required_capabilities"
        ]
      }
    },
    {
      "if": {
        "required": [
          "required_capabilities"
        ]
      },
      "then": {
        "anyOf": [
          {
            "required": [
              "via_vpn_ports"
            ]
          },
          {
            "required": [
              "learned_ip"
            ]
          }
        ]
      }
    }
  ],
  "dependentRequired": {
    "learned_ip": [
      "required_capabilities",
      "minimum_consumer_contract"
    ],
    "via_vpn_ports": [
      "required_capabilities"
    ]
  },
  "description": "Phase 1 contract. Semantic, signature, hash and time checks also require client_api.rulesets; synthetic is never production authority.",
  "properties": {
    "artifacts": {
      "items": {
        "additionalProperties": false,
        "allOf": [
          {
            "if": {
              "properties": {
                "format": {
                  "const": "devour-rules-own-data-v1"
                }
              }
            },
            "then": {
              "properties": {
                "size": {
                  "maximum": 65536,
                  "minimum": 1,
                  "type": "integer"
                }
              }
            }
          }
        ],
        "properties": {
          "format": {
            "enum": [
              "devour-rules-shard-v1",
              "devour-rules-own-data-v1",
              "devour-rule-ports-shard-v1",
              "devour-rules-learned-ip-v1"
            ]
          },
          "path": {
            "pattern": "^/ruleset-assets/[0-9a-f]{64}$",
            "type": "string"
          },
          "required": {
            "const": true
          },
          "sha256": {
            "pattern": "^[0-9a-f]{64}$",
            "type": "string"
          },
          "size": {
            "maximum": 4194304,
            "minimum": 1,
            "type": "integer"
          }
        },
        "required": [
          "sha256",
          "size",
          "format",
          "required",
          "path"
        ],
        "type": "object"
      },
      "maxItems": 16,
      "minItems": 2,
      "type": "array",
      "uniqueItems": true
    },
    "audience": {
      "const": "devour"
    },
    "categories": {
      "additionalProperties": false,
      "properties": {
        "blocked_via_vpn": {
          "additionalProperties": false,
          "properties": {
            "artifacts": {
              "items": {
                "pattern": "^[0-9a-f]{64}$",
                "type": "string"
              },
              "maxItems": 16,
              "minItems": 0,
              "type": "array",
              "uniqueItems": true
            },
            "records": {
              "maximum": 200000,
              "minimum": 0,
              "type": "integer"
            }
          },
          "required": [
            "records",
            "artifacts"
          ],
          "type": "object"
        },
        "never_direct": {
          "additionalProperties": false,
          "properties": {
            "artifacts": {
              "items": {
                "pattern": "^[0-9a-f]{64}$",
                "type": "string"
              },
              "maxItems": 16,
              "minItems": 0,
              "type": "array",
              "uniqueItems": true
            },
            "records": {
              "maximum": 200000,
              "minimum": 0,
              "type": "integer"
            }
          },
          "required": [
            "records",
            "artifacts"
          ],
          "type": "object"
        }
      },
      "required": [
        "never_direct",
        "blocked_via_vpn"
      ],
      "type": "object"
    },
    "content_created_at": {
      "format": "date-time",
      "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$",
      "type": "string"
    },
    "default_action": {
      "const": "direct"
    },
    "expires_at": {
      "format": "date-time",
      "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$",
      "type": "string"
    },
    "issued_at": {
      "format": "date-time",
      "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$",
      "type": "string"
    },
    "kind": {
      "enum": [
        "devour-ruleset-ru-direct",
        "devour-ruleset-blocked-only"
      ]
    },
    "last_known_good_max_s": {
      "const": 86400,
      "type": "integer"
    },
    "learned_ip": {
      "additionalProperties": false,
      "properties": {
        "artifacts": {
          "items": {
            "pattern": "^[0-9a-f]{64}$",
            "type": "string"
          },
          "maxItems": 1,
          "minItems": 1,
          "type": "array"
        },
        "expires_at": {
          "description": "Earliest export plus configured validity (maximum 86400 seconds). Every observed member stays VPN until this absolute deadline; missing or expired shard requires full tunnel.",
          "format": "date-time",
          "type": "string"
        },
        "exported_at": {
          "description": "Earliest controller export time across all boxes; per-member ipset timeouts are private audit data only.",
          "format": "date-time",
          "type": "string"
        },
        "records": {
          "maximum": 100000,
          "minimum": 0,
          "type": "integer"
        }
      },
      "required": [
        "records",
        "artifacts",
        "exported_at",
        "expires_at"
      ],
      "type": "object"
    },
    "minimum_consumer_contract": {
      "enum": [
        "ruleset-v1",
        "ruleset-v1-ports",
        "ruleset-v1-learned",
        "ruleset-v1-learned-ports"
      ]
    },
    "name": {
      "enum": [
        "ru-direct",
        "blocked-only"
      ]
    },
    "own_data_artifact": {
      "pattern": "^[0-9a-f]{64}$",
      "type": "string"
    },
    "precedence": {
      "const": [
        "never_direct",
        "blocked_via_vpn"
      ]
    },
    "preset": {
      "enum": [
        "ru-direct",
        "blocked-only"
      ]
    },
    "required_capabilities": {
      "items": {
        "enum": [
          "ruleset-ports-v1",
          "ruleset-learned-ip-v1"
        ]
      },
      "maxItems": 2,
      "minItems": 1,
      "type": "array",
      "uniqueItems": true
    },
    "ruleset_generation": {
      "pattern": "^[0-9a-f]{64}$",
      "type": "string"
    },
    "ruleset_sha256": {
      "pattern": "^[0-9a-f]{64}$",
      "type": "string"
    },
    "schema": {
      "const": 1,
      "type": "integer"
    },
    "semantics_version": {
      "const": 1,
      "type": "integer"
    },
    "signature": {
      "additionalProperties": false,
      "properties": {
        "alg": {
          "const": "ed25519"
        },
        "canonicalization": {
          "const": "devour-json-v1"
        },
        "key_id": {
          "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$",
          "type": "string"
        },
        "value": {
          "pattern": "^[A-Za-z0-9+/]{86}==$",
          "type": "string"
        }
      },
      "required": [
        "alg",
        "canonicalization",
        "key_id",
        "value"
      ],
      "type": "object"
    },
    "source_checked_at": {
      "format": "date-time",
      "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$",
      "type": "string"
    },
    "source_publication_version": {
      "maximum": 9007199254740991,
      "minimum": 1,
      "type": "integer"
    },
    "source_revision": {
      "maximum": 9007199254740991,
      "minimum": 1,
      "type": "integer"
    },
    "synthetic": {
      "type": "boolean"
    },
    "version": {
      "maximum": 9007199254740991,
      "minimum": 1,
      "type": "integer"
    },
    "via_vpn_ports": {
      "additionalProperties": false,
      "properties": {
        "artifacts": {
          "items": {
            "pattern": "^[0-9a-f]{64}$",
            "type": "string"
          },
          "maxItems": 16,
          "minItems": 0,
          "type": "array",
          "uniqueItems": true
        },
        "records": {
          "maximum": 200000,
          "minimum": 1,
          "type": "integer"
        }
      },
      "required": [
        "records",
        "artifacts"
      ],
      "type": "object"
    }
  },
  "required": [
    "schema",
    "audience",
    "version",
    "source_revision",
    "source_publication_version",
    "issued_at",
    "expires_at",
    "signature",
    "semantics_version",
    "synthetic",
    "ruleset_generation",
    "ruleset_sha256",
    "categories",
    "artifacts",
    "own_data_artifact",
    "content_created_at",
    "source_checked_at",
    "minimum_consumer_contract",
    "kind",
    "name",
    "preset",
    "default_action",
    "precedence",
    "last_known_good_max_s"
  ],
  "title": "Signed ruleset metadata schema 1",
  "type": "object"
}
)SCHEMA")},
}; return result; }
}
