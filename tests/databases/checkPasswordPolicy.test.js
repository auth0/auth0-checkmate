const { expect } = require("chai");
const checkPasswordPolicy = require("../../analyzer/lib/databases/checkPasswordPolicy");
const CONSTANTS = require("../../analyzer/lib/constants");

describe("checkPasswordPolicy", function () {
  it("should return failure if no databases are provided", async function () {
    const options = {
      databases: [], // Empty databases array
    };

    const { details: report } = await checkPasswordPolicy(options);
    expect(report).to.have.lengthOf(1);
    expect(report[0].field).to.equal("no_database_connections_found");
    expect(report[0].status).to.equal(CONSTANTS.FAIL);
  });

  it('should return failure if passwordPolicy is "none"', async function () {
    const options = {
      databases: [
        {
          name: "DB 1",
          options: {
            passwordPolicy: "none", // Password policy is "none"
          },
        },
      ],
    };

    const { details: report } = await checkPasswordPolicy(options);
    expect(report).to.have.lengthOf(1);
    expect(report[0].field).to.equal("password_policy");
    expect(report[0].status).to.equal(CONSTANTS.FAIL);
    expect(report[0].value).to.equal("none");
  });

  it('should return failure if passwordPolicy is "low"', async function () {
    const options = {
      databases: [
        {
          name: "DB 2",
          options: {
            passwordPolicy: "low", // Password policy is "low"
          },
        },
      ],
    };

    const { details: report } = await checkPasswordPolicy(options);
    expect(report).to.have.lengthOf(1);
    expect(report[0].field).to.equal("password_policy");
    expect(report[0].status).to.equal(CONSTANTS.FAIL);
    expect(report[0].value).to.equal("low");
  });

  it('should return failure if passwordPolicy is "fair"', async function () {
    const options = {
      databases: [
        {
          name: "DB 3",
          options: {
            passwordPolicy: "fair", // Password policy is "fair"
          },
        },
      ],
    };

    const { details: report } = await checkPasswordPolicy(options);
    expect(report).to.have.lengthOf(1);
    expect(report[0].field).to.equal("password_policy");
    expect(report[0].status).to.equal(CONSTANTS.FAIL);
    expect(report[0].value).to.equal("fair");
  });

  it('should return success if passwordPolicy is "good"', async function () {
    const options = {
      databases: [
        {
          name: "DB 4",
          options: {
            passwordPolicy: "good", // Password policy is "good"
          },
        },
      ],
    };

    const { details: report } = await checkPasswordPolicy(options);
    expect(report).to.have.lengthOf(1);
    expect(report[0].field).to.equal("password_policy");
    expect(report[0].status).to.equal(CONSTANTS.SUCCESS);
    expect(report[0].value).to.equal("good");
  });

  it('should return success if passwordPolicy is "excellent"', async function () {
    const options = {
      databases: [
        {
          name: "DB 5",
          options: {
            passwordPolicy: "excellent", // Password policy is "excellent"
          },
        },
      ],
    };

    const { details: report } = await checkPasswordPolicy(options);
    expect(report).to.have.lengthOf(1);
    expect(report[0].field).to.equal("password_policy");
    expect(report[0].status).to.equal(CONSTANTS.SUCCESS);
    expect(report[0].value).to.equal("excellent");
  });

  it("should handle multiple databases with different password policies", async function () {
    const options = {
      databases: [
        {
          name: "DB 1",
          options: {
            passwordPolicy: "none", // Password policy is "none"
          },
        },
        {
          name: "DB 2",
          options: {
            passwordPolicy: "low", // Password policy is "low"
          },
        },
        {
          name: "DB 3",
          options: {
            passwordPolicy: "good", // Password policy is "good"
          },
        },
      ],
    };

    const { details: report } = await checkPasswordPolicy(options);
    expect(report).to.have.lengthOf(3);

    // DB 1: Password policy "none", should fail
    expect(report[0].field).to.equal("password_policy");
    expect(report[0].status).to.equal(CONSTANTS.FAIL);
    expect(report[0].value).to.equal("none");

    // DB 2: Password policy "low", should fail
    expect(report[1].field).to.equal("password_policy");
    expect(report[1].status).to.equal(CONSTANTS.FAIL);
    expect(report[1].value).to.equal("low");

    // DB 3: Password policy "good", should succeed
    expect(report[2].field).to.equal("password_policy");
    expect(report[2].status).to.equal(CONSTANTS.SUCCESS);
    expect(report[2].value).to.equal("good");
  });

  describe("flexible password policy (password_options)", function () {
    it("should return success when min_length is at least 8", async function () {
      const options = {
        databases: [
          {
            name: "Flexible DB",
            options: {
              password_options: {
                complexity: { min_length: 12, character_types: ["lowercase", "uppercase"] },
                history: { active: true, size: 5 },
              },
            },
          },
        ],
      };

      const { details: report } = await checkPasswordPolicy(options);
      expect(report).to.have.lengthOf(1);
      expect(report[0].field).to.equal("flexible_password_policy_success");
      expect(report[0].status).to.equal(CONSTANTS.SUCCESS);
      expect(report[0].value).to.equal(12);
    });

    it("should return failure when min_length is below 8", async function () {
      const options = {
        databases: [
          {
            name: "Flexible DB",
            options: { password_options: { complexity: { min_length: 6 } } },
          },
        ],
      };

      const { details: report } = await checkPasswordPolicy(options);
      expect(report).to.have.lengthOf(1);
      expect(report[0].field).to.equal("flexible_password_policy_fail");
      expect(report[0].status).to.equal(CONSTANTS.FAIL);
      expect(report[0].value).to.equal(6);
    });

    it("should return failure when min_length is not set", async function () {
      const options = {
        databases: [
          {
            name: "Flexible DB",
            options: { password_options: { history: { active: true, size: 5 } } },
          },
        ],
      };

      const { details: report } = await checkPasswordPolicy(options);
      expect(report).to.have.lengthOf(1);
      expect(report[0].field).to.equal("flexible_password_policy_no_min_length");
      expect(report[0].status).to.equal(CONSTANTS.FAIL);
    });

    it("should still report missing_password_policy when neither format is present", async function () {
      const options = { databases: [{ name: "Bare DB", options: {} }] };

      const { details: report } = await checkPasswordPolicy(options);
      expect(report).to.have.lengthOf(1);
      expect(report[0].field).to.equal("missing_password_policy");
      expect(report[0].status).to.equal(CONSTANTS.FAIL);
    });
  });

  describe("backwards compatibility with legacy passwordPolicy", function () {
    it("should evaluate legacy passwordPolicy when password_options is also present", async function () {
      const options = {
        databases: [
          {
            name: "Mixed DB",
            options: {
              passwordPolicy: "low",
              password_options: { complexity: { min_length: 12 } },
            },
          },
        ],
      };

      const { details: report } = await checkPasswordPolicy(options);
      expect(report).to.have.lengthOf(1);
      expect(report[0].field).to.equal("password_policy");
      expect(report[0].status).to.equal(CONSTANTS.FAIL);
      expect(report[0].value).to.equal("low");
    });

    it("should evaluate legacy passwordPolicy when password_options is empty", async function () {
      const options = {
        databases: [
          { name: "Legacy DB", options: { passwordPolicy: "good", password_options: {} } },
        ],
      };

      const { details: report } = await checkPasswordPolicy(options);
      expect(report).to.have.lengthOf(1);
      expect(report[0].field).to.equal("password_policy");
      expect(report[0].status).to.equal(CONSTANTS.SUCCESS);
      expect(report[0].value).to.equal("good");
    });
  });
});
