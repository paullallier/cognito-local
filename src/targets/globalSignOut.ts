import {
  GlobalSignOutRequest,
  GlobalSignOutResponse,
} from "aws-sdk/clients/cognitoidentityserviceprovider";
import jwt from "jsonwebtoken";
import { InvalidParameterError, NotAuthorizedError } from "../errors";
import { Services } from "../services";
import { Token } from "../services/tokenGenerator";
import { Target } from "./Target";

export type GlobalSignOutTarget = Target<
  GlobalSignOutRequest,
  GlobalSignOutResponse
>;

type GlobalSignOutServices = Pick<Services, "cognito" | "clock">;

/** The signed-in user's own sign-out everywhere: all their refresh tokens stop working. */
export const GlobalSignOut =
  ({ cognito, clock }: GlobalSignOutServices): GlobalSignOutTarget =>
  async (ctx, req) => {
    const decodedToken = jwt.decode(req.AccessToken) as Token | null;
    if (!decodedToken) {
      ctx.logger.info("Unable to decode token");
      throw new InvalidParameterError();
    }

    const userPool = await cognito.getUserPoolForClientId(
      ctx,
      decodedToken.client_id
    );
    const user = await userPool.getUserByUsername(ctx, decodedToken.username);
    if (!user) {
      throw new NotAuthorizedError();
    }

    await userPool.saveUser(ctx, {
      ...user,
      RefreshTokens: [],
      UserLastModifiedDate: clock.get(),
    });

    return {};
  };
