import { PasswordHistoryPolicyViolationError } from "../errors";
import { User, UserPoolService } from "./userPoolService";

/** Real Cognito never keeps more than 24 previous passwords. */
const MAX_TRACKED = 24;

type PoolWithPasswordPolicy = Pick<UserPoolService, "options">;

/**
 * The pool's PasswordHistorySize; 0 when the pool keeps no history. The pinned
 * aws-sdk types predate the field, but the pool keeps whatever it was sent.
 */
export const passwordHistorySize = (userPool: PoolWithPasswordPolicy): number =>
  (
    userPool.options.Policies?.PasswordPolicy as
      | { PasswordHistorySize?: number }
      | undefined
  )?.PasswordHistorySize ?? 0;

/**
 * Password and history for a user taking a new password. As in Cognito, a pool
 * with a history of N refuses the user's last N passwords, the current one
 * included, temporary passwords too. Pools without a history keep none, so
 * users there look exactly as they did before history was supported.
 */
export const withNewPassword = (
  userPool: PoolWithPasswordPolicy,
  user: Pick<User, "Password" | "PasswordHistory">,
  password: string
): Pick<User, "Password" | "PasswordHistory"> => {
  const size = passwordHistorySize(userPool);
  if (size <= 0) {
    return { Password: password, PasswordHistory: undefined };
  }

  const history = user.PasswordHistory ?? [user.Password];
  if (history.slice(0, size).includes(password)) {
    throw new PasswordHistoryPolicyViolationError();
  }

  return {
    Password: password,
    PasswordHistory: [password, ...history].slice(0, MAX_TRACKED),
  };
};
