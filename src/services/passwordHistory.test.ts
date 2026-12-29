import { PasswordHistoryPolicyViolationError } from "../errors";
import { passwordHistorySize, withNewPassword } from "./passwordHistory";

const pool = (PasswordHistorySize?: number) => ({
  options: {
    Id: "test",
    Policies: {
      PasswordPolicy: { PasswordHistorySize } as Record<string, unknown>,
    },
  },
});

describe("password history", () => {
  it("is off when the pool sets no history", () => {
    expect(passwordHistorySize({ options: { Id: "test" } })).toEqual(0);
    expect(
      withNewPassword(pool(undefined), { Password: "old" }, "old")
    ).toEqual({ Password: "old", PasswordHistory: undefined });
  });

  it("refuses the current password, temporary or not", () => {
    expect(() =>
      withNewPassword(pool(10), { Password: "temp" }, "temp")
    ).toThrow(PasswordHistoryPolicyViolationError);
  });

  it("refuses any of the last N passwords and accepts a new one", () => {
    let user = { Password: "p0" } as {
      Password: string;
      PasswordHistory?: string[];
    };
    user = withNewPassword(pool(3), user, "p1");
    user = withNewPassword(pool(3), user, "p2");
    expect(user.PasswordHistory).toEqual(["p2", "p1", "p0"]);

    for (const reused of ["p2", "p1", "p0"]) {
      expect(() => withNewPassword(pool(3), user, reused)).toThrow(
        new PasswordHistoryPolicyViolationError()
      );
    }

    user = withNewPassword(pool(3), user, "p3");
    expect(withNewPassword(pool(3), user, "p0").Password).toEqual("p0");
  });

  it("uses the error code and message real Cognito returns", () => {
    const error = new PasswordHistoryPolicyViolationError();
    expect(error.code).toEqual("PasswordHistoryPolicyViolationException");
    expect(error.message).toEqual("Password has previously been used");
  });
});
