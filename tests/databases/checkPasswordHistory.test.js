const { expect } = require("chai");
const checkPasswordHistory = require("../../analyzer/lib/databases/checkPasswordHistory");
const CONSTANTS = require("../../analyzer/lib/constants");

describe("checkPasswordHistory", function () {
  it("should return failure if no databases are provided", async function () {
    const options = {
      databases: [], // Empty databases array
    };

    const { details: report } = await checkPasswordHistory(options);
    expect(report).to.have.lengthOf(1);
    expect(report[0].field).to.equal("no_database_connections_found");
    expect(report[0].status).to.equal(CONSTANTS.FAIL);
  });

  it("should return failure if password history is disabled", async function () {
    const options = {
      databases: [
        {
          name: "Default DB",
          options: {
            password_history: {
              enable: false, // Password history is disabled
              size: 5,
            },
          },
        },
      ],
    };

    const { details: report } = await checkPasswordHistory(options);
    expect(report).to.have.lengthOf(1);
    expect(report[0].field).to.equal("password_history_disabled");
    expect(report[0].status).to.equal(CONSTANTS.FAIL);
  });

  it("should return success if password history is enabled", async function () {
    const options = {
      databases: [
        {
          name: "Default DB",
          options: {
            password_history: {
              enable: true, // Password history is enabled
              size: 5,
            },
          },
        },
      ],
    };

    const { details: report } = await checkPasswordHistory(options);
    expect(report).to.have.lengthOf(1);
    expect(report[0].field).to.equal("password_history_enabled");
    expect(report[0].status).to.equal(CONSTANTS.SUCCESS);
    expect(report[0].value).to.equal(5);
  });

  it("should handle multiple databases with different password history configurations", async function () {
    const options = {
      databases: [
        {
          name: "DB 1",
          options: {
            password_history: {
              enable: false, // Password history is disabled (failure case)
              size: 5,
            },
          },
        },
        {
          name: "DB 2",
          options: {
            password_history: {
              enable: true, // Password history is enabled (success case)
              size: 10,
            },
          },
        },
      ],
    };

    const { details: report } = await checkPasswordHistory(options);
    expect(report).to.have.lengthOf(2);

    // DB 1: Password history disabled, should fail
    expect(report[0].field).to.equal("password_history_disabled");
    expect(report[0].status).to.equal(CONSTANTS.FAIL);

    // DB 2: Password history enabled, should succeed
    expect(report[1].field).to.equal("password_history_enabled");
    expect(report[1].status).to.equal(CONSTANTS.SUCCESS);
    expect(report[1].value).to.equal(10);
  });

  describe("flexible password policy (password_options)", function () {
    it("should report enabled when password_options.history.active is true", async function () {
      const options = {
        databases: [
          { name: "Flexible DB", options: { password_options: { history: { active: true, size: 10 } } } },
        ],
      };

      const { details: report } = await checkPasswordHistory(options);
      expect(report).to.have.lengthOf(1);
      expect(report[0].field).to.equal("password_history_enabled");
      expect(report[0].status).to.equal(CONSTANTS.SUCCESS);
      expect(report[0].value).to.equal(10);
    });

    it("should report disabled when password_options.history.active is false", async function () {
      const options = {
        databases: [
          { name: "Flexible DB", options: { password_options: { history: { active: false, size: 5 } } } },
        ],
      };

      const { details: report } = await checkPasswordHistory(options);
      expect(report).to.have.lengthOf(1);
      expect(report[0].field).to.equal("password_history_disabled");
      expect(report[0].status).to.equal(CONSTANTS.FAIL);
    });
  });

  describe("backwards compatibility with legacy password_history", function () {
    it("should prefer legacy password_history when both are present", async function () {
      const options = {
        databases: [
          {
            name: "Mixed DB",
            options: {
              password_history: { enable: false, size: 5 },
              password_options: { history: { active: true, size: 10 } },
            },
          },
        ],
      };

      const { details: report } = await checkPasswordHistory(options);
      expect(report).to.have.lengthOf(1);
      expect(report[0].field).to.equal("password_history_disabled");
      expect(report[0].status).to.equal(CONSTANTS.FAIL);
    });
  });
});
