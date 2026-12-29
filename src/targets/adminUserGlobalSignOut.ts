import {
  AdminUserGlobalSignOutRequest,
  AdminUserGlobalSignOutResponse,
} from "aws-sdk/clients/cognitoidentityserviceprovider";
import { UserNotFoundError } from "../errors";
import { Services } from "../services";
import { Target } from "./Target";

export type AdminUserGlobalSignOutTarget = Target<
  AdminUserGlobalSignOutRequest,
  AdminUserGlobalSignOutResponse
>;

type AdminUserGlobalSignOutServices = Pick<Services, "cognito" | "clock">;

/**
 * Signs the user out everywhere: every refresh token the user holds stops
 * working, so no new access or ID tokens can be issued from them.
 */
export const AdminUserGlobalSignOut =
  ({
    cognito,
    clock,
  }: AdminUserGlobalSignOutServices): AdminUserGlobalSignOutTarget =>
  async (ctx, req) => {
    const userPool = await cognito.getUserPool(ctx, req.UserPoolId);
    const user = await userPool.getUserByUsername(ctx, req.Username);
    if (!user) {
      throw new UserNotFoundError("User does not exist.");
    }

    await userPool.saveUser(ctx, {
      ...user,
      RefreshTokens: [],
      UserLastModifiedDate: clock.get(),
    });

    return {};
  };
