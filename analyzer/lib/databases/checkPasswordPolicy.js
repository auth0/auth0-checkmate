/*
{
    databases: [
  {
    "id": "con_JBv3Nu3wcKQni7Vv",
    "options": {
      "import_mode": false,
      "configuration": {},
      "disable_signup": true,
      "passwordPolicy": "good",
      "passkey_options": {
        "challenge_ui": "both",
        "local_enrollment_enabled": true,
        "progressive_enrollment_enabled": true
      },
      "password_history": {
        "size": 5,
        "enable": false
      },
      "strategy_version": 2,
      "password_dictionary": {
        "enable": false,
        "dictionary": []
      },
      "authentication_methods": {
        "passkey": {
          "enabled": false
        },
        "password": {
          "enabled": true
        }
      },
      "brute_force_protection": true,
      "password_no_personal_info": {
        "enable": false
      },
      "password_complexity_options": {
        "min_length": 8
      },
      "enabledDatabaseCustomization": false
    },
    "strategy": "auth0",
    "name": "Username-Password-Authentication",
    "is_domain_connection": false,
    "realms": [
      "Username-Password-Authentication"
    ],
    "enabled_clients": [
    ]
  }
]    
}
*/
const _ = require("lodash");
const executeCheck = require("../executeCheck");
const CONSTANTS = require("../constants");

// Minimum length matching the legacy "good" password policy level.
const FLEXIBLE_POLICY_MIN_LENGTH = 8;

// Flexible password policy stores its configuration in `options.password_options`
// and removes the legacy `options.passwordPolicy` attribute.
function checkFlexiblePasswordPolicy(connection) {
  const minLength = _.get(
    connection,
    "options.password_options.complexity.min_length",
  );
  if (!_.isNumber(minLength)) {
    return {
      name: connection.name,
      field: "flexible_password_policy_no_min_length",
      status: CONSTANTS.FAIL,
    };
  }
  const passes = minLength >= FLEXIBLE_POLICY_MIN_LENGTH;
  return {
    name: connection.name,
    field: passes
      ? "flexible_password_policy_success"
      : "flexible_password_policy_fail",
    status: passes ? CONSTANTS.SUCCESS : CONSTANTS.FAIL,
    value: minLength,
  };
}

function checkPasswordPolicy(options) {
  const { databases } = options || [];
  return executeCheck("checkPasswordPolicy", (callback) => {
    const report = [];
    if (_.isEmpty(databases)) {
      report.push({
        field: "no_database_connections_found",
        status: CONSTANTS.FAIL,
      });
      return callback(report);
    }
    databases.forEach((connection) => {
      if (
        !connection.options.passwordPolicy &&
        !_.isEmpty(_.get(connection, "options.password_options"))
      ) {
        report.push(checkFlexiblePasswordPolicy(connection));
        return;
      }
      var status = CONSTANTS.FAIL;
      switch (connection.options.passwordPolicy) {
        case "none":
        case "low":
        case "fair":
          status = CONSTANTS.FAIL;
          break;
        case "good":
        case "excellent":
          status = CONSTANTS.SUCCESS;
          break;
      }
      report.push({
        name: connection.name,
        field: connection.options.passwordPolicy
          ? "password_policy"
          : "missing_password_policy",
        status: status,
        value: connection.options.passwordPolicy,
      });
    });
    return callback(report);
  });
}

module.exports = checkPasswordPolicy;
