import {
  RespondToAuthChallengeRequest,
  RespondToAuthChallengeResponse,
} from "aws-sdk/clients/cognitoidentityserviceprovider";
import {
  CodeMismatchError,
  InvalidParameterError,
  NotAuthorizedError,
  UnsupportedError,
} from "../errors";
import { Services } from "../services";
import { User } from "../services/userPoolService";
import { withNewPassword } from "../services/passwordHistory";
import { Target } from "./Target";

export type RespondToAuthChallengeTarget = Target<
  RespondToAuthChallengeRequest,
  RespondToAuthChallengeResponse
>;

type RespondToAuthChallengeService = Pick<
  Services,
  "clock" | "cognito" | "triggers" | "tokenGenerator"
>;

export const RespondToAuthChallenge =
  ({
    clock,
    cognito,
    triggers,
    tokenGenerator,
  }: RespondToAuthChallengeService): RespondToAuthChallengeTarget =>
  async (ctx, req) => {
    if (!req.ChallengeResponses) {
      throw new InvalidParameterError(
        "Missing required parameter challenge responses"
      );
    }
    if (!req.ChallengeResponses.USERNAME) {
      throw new InvalidParameterError("Missing required parameter USERNAME");
    }
    if (!req.Session) {
      throw new InvalidParameterError("Missing required parameter Session");
    }

    const userPool = await cognito.getUserPoolForClientId(ctx, req.ClientId);
    const userPoolClient = await cognito.getAppClient(ctx, req.ClientId);

    const user = await userPool.getUserByUsername(
      ctx,
      req.ChallengeResponses.USERNAME
    );
    if (!user || !userPoolClient) {
      throw new NotAuthorizedError();
    }

    // The user as saved by this challenge: anything stored later (the refresh
    // token) must build on it, or it would undo the challenge's changes.
    let savedUser: User;

    if (req.ChallengeName === "SMS_MFA") {
      if (user.MFACode !== req.ChallengeResponses.SMS_MFA_CODE) {
        throw new CodeMismatchError();
      }

      savedUser = {
        ...user,
        MFACode: undefined,
        UserLastModifiedDate: clock.get(),
      };
      await userPool.saveUser(ctx, savedUser);
    } else if (req.ChallengeName === "NEW_PASSWORD_REQUIRED") {
      if (!req.ChallengeResponses.NEW_PASSWORD) {
        throw new InvalidParameterError(
          "Missing required parameter NEW_PASSWORD"
        );
      }

      // Cognito only issues this challenge to a user who must change a
      // temporary password; a session cannot be used to bypass that.
      if (user.UserStatus !== "FORCE_CHANGE_PASSWORD") {
        throw new NotAuthorizedError("Invalid session for the user.");
      }

      savedUser = {
        ...user,
        ...withNewPassword(userPool, user, req.ChallengeResponses.NEW_PASSWORD),
        UserLastModifiedDate: clock.get(),
        UserStatus: "CONFIRMED",
      };
      await userPool.saveUser(ctx, savedUser);
    } else {
      throw new UnsupportedError(
        `respondToAuthChallenge with ChallengeName=${req.ChallengeName}`
      );
    }

    if (triggers.enabled("PostAuthentication")) {
      await triggers.postAuthentication(ctx, {
        clientId: req.ClientId,
        clientMetadata: req.ClientMetadata,
        source: "PostAuthentication_Authentication",
        userAttributes: user.Attributes,
        username: user.Username,
        userPoolId: userPool.options.Id,
      });
    }

    const userGroups = await userPool.listUserGroupMembership(ctx, user);

    const tokens = await tokenGenerator.generate(
      ctx,
      user,
      userGroups,
      userPoolClient,
      req.ClientMetadata,
      "Authentication"
    );

    // Like Cognito, the refresh token issued when a challenge completes is usable
    // with REFRESH_TOKEN_AUTH, so store it as InitiateAuth does.
    await userPool.storeRefreshToken(ctx, tokens.RefreshToken, savedUser);

    return {
      ChallengeParameters: {},
      AuthenticationResult: tokens,
    };
  };
