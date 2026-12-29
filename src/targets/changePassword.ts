import {
  ChangePasswordRequest,
  ChangePasswordResponse,
} from "aws-sdk/clients/cognitoidentityserviceprovider";
import jwt from "jsonwebtoken";
import { Services } from "../services";
import { InvalidParameterError, NotAuthorizedError } from "../errors";
import { Token } from "../services/tokenGenerator";
import { withNewPassword } from "../services/passwordHistory";
import { Target } from "./Target";

export type ChangePasswordTarget = Target<
  ChangePasswordRequest,
  ChangePasswordResponse
>;

type ChangePasswordServices = Pick<Services, "cognito" | "clock">;

export const ChangePassword =
  ({ cognito, clock }: ChangePasswordServices): ChangePasswordTarget =>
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

    if (req.PreviousPassword !== user.Password) {
      // Cognito answers a wrong password as NotAuthorizedException; InvalidPasswordException
      // is only for a new password that breaks the pool policy.
      throw new NotAuthorizedError("Incorrect username or password.");
    }

    await userPool.saveUser(ctx, {
      ...user,
      ...withNewPassword(userPool, user, req.ProposedPassword),
      UserLastModifiedDate: clock.get(),
    });

    return {};
  };
