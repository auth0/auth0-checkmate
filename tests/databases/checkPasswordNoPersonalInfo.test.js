const { expect } = require("chai");
const checkPasswordNoPersonalInfo = require("../../analyzer/lib/databases/checkPasswordNoPersonalInfo");
const CONSTANTS = require("../../analyzer/lib/constants");

describe("checkPasswordNoPersonalInfo", function () {
  it("should return failure if no databases are provided", async function () {
    const options = {
      databases: [], // Empty databases array
    };

    const { details: report } = await checkPasswordNoPersonalInfo(options);
    expect(report).to.have.lengthOf(1);
    expect(report[0].field).to.equal("no_database_connections_found");
    expect(report[0].status).to.equal(CONSTANTS.FAIL);
  });

  it("should return failure if password_no_personal_info is disabled", async function () {
    const options = {
      databases: [
        {
          name: "Default DB",
          options: {
            password_no_personal_info: {
              enable: false, // Personal info disallowed is disabled
            },
          },
        },
      ],
    };

    const { details: report } = await checkPasswordNoPersonalInfo(options);
    expect(report).to.have.lengthOf(1);
    expect(report[0].field).to.equal("password_no_personal_info_disabled");
    expect(report[0].status).to.equal(CONSTANTS.FAIL);
  });

  it("should return success if password_no_personal_info is enabled", async function () {
    const options = {
      databases: [
        {
          name: "Default DB",
          options: {
            password_no_personal_info: {
              enable: true, // Personal info disallowed is enabled
            },
          },
        },
      ],
    };

    const { details: report } = await checkPasswordNoPersonalInfo(options);
    expect(report).to.have.lengthOf(1);
    expect(report[0].field).to.equal("password_no_personal_info_enable");
    expect(report[0].status).to.equal(CONSTANTS.SUCCESS);
  });

  it("should handle multiple databases with different personal info configurations", async function () {
    const options = {
      databases: [
        {
          name: "DB 1",
          options: {
            password_no_personal_info: {
              enable: false, // Personal info disallowed is disabled (failure case)
            },
          },
        },
        {
          name: "DB 2",
          options: {
            password_no_personal_info: {
              enable: true, // Personal info disallowed is enabled (success case)
            },
          },
        },
      ],
    };

    const { details: report } = await checkPasswordNoPersonalInfo(options);
    expect(report).to.have.lengthOf(2);

    // DB 1: Personal info disallowed is disabled, should fail
    expect(report[0].field).to.equal("password_no_personal_info_disabled");
    expect(report[0].status).to.equal(CONSTANTS.FAIL);

    // DB 2: Personal info disallowed is enabled, should succeed
    expect(report[1].field).to.equal("password_no_personal_info_enable");
    expect(report[1].status).to.equal(CONSTANTS.SUCCESS);
  });

  describe("flexible password policy (password_options)", function () {
    it("should report enabled when password_options.profile_data.active is true", async function () {
      const options = {
        databases: [
          { name: "Flexible DB", options: { password_options: { profile_data: { active: true } } } },
        ],
      };

      const { details: report } = await checkPasswordNoPersonalInfo(options);
      expect(report).to.have.lengthOf(1);
      expect(report[0].field).to.equal("password_no_personal_info_enable");
      expect(report[0].status).to.equal(CONSTANTS.SUCCESS);
    });

    it("should report disabled when password_options.profile_data.active is false", async function () {
      const options = {
        databases: [
          { name: "Flexible DB", options: { password_options: { profile_data: { active: false } } } },
        ],
      };

      const { details: report } = await checkPasswordNoPersonalInfo(options);
      expect(report).to.have.lengthOf(1);
      expect(report[0].field).to.equal("password_no_personal_info_disabled");
      expect(report[0].status).to.equal(CONSTANTS.FAIL);
    });
  });

  describe("backwards compatibility with legacy password_no_personal_info", function () {
    it("should prefer legacy password_no_personal_info when both are present", async function () {
      const options = {
        databases: [
          {
            name: "Mixed DB",
            options: {
              password_no_personal_info: { enable: true },
              password_options: { profile_data: { active: false } },
            },
          },
        ],
      };

      const { details: report } = await checkPasswordNoPersonalInfo(options);
      expect(report).to.have.lengthOf(1);
      expect(report[0].field).to.equal("password_no_personal_info_enable");
      expect(report[0].status).to.equal(CONSTANTS.SUCCESS);
    });
  });
});
