import { ClockFake } from "../__tests__/clockFake";
import { newMockCognitoService } from "../__tests__/mockCognitoService";
import { newMockUserPoolService } from "../__tests__/mockUserPoolService";
import { TestContext } from "../__tests__/testContext";
import * as TDB from "../__tests__/testDataBuilder";
import { UserNotFoundError } from "../errors";
import { UserPoolService } from "../services";
import {
  AdminUserGlobalSignOut,
  AdminUserGlobalSignOutTarget,
} from "./adminUserGlobalSignOut";

describe("AdminUserGlobalSignOut target", () => {
  let adminUserGlobalSignOut: AdminUserGlobalSignOutTarget;
  let mockUserPoolService: jest.Mocked<UserPoolService>;
  let clock: ClockFake;

  beforeEach(() => {
    mockUserPoolService = newMockUserPoolService();
    clock = new ClockFake(new Date());
    adminUserGlobalSignOut = AdminUserGlobalSignOut({
      cognito: newMockCognitoService(mockUserPoolService),
      clock,
    });
  });

  it("revokes every refresh token the user holds", async () => {
    const user = { ...TDB.user(), RefreshTokens: ["one", "two"] };
    mockUserPoolService.getUserByUsername.mockResolvedValue(user);
    const now = clock.advanceBy(1000);

    await adminUserGlobalSignOut(TestContext, {
      UserPoolId: "test",
      Username: user.Username,
    });

    expect(mockUserPoolService.saveUser).toHaveBeenCalledWith(TestContext, {
      ...user,
      RefreshTokens: [],
      UserLastModifiedDate: now,
    });
  });

  it("refuses an unknown user", async () => {
    mockUserPoolService.getUserByUsername.mockResolvedValue(null);

    await expect(
      adminUserGlobalSignOut(TestContext, {
        UserPoolId: "test",
        Username: "nobody",
      })
    ).rejects.toEqual(new UserNotFoundError("User does not exist."));
    expect(mockUserPoolService.saveUser).not.toHaveBeenCalled();
  });
});
