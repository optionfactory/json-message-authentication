package net.optionfactory.jma;

import tools.jackson.databind.DatabindException;

/// Base type for token-verification failures produced by this library. Catch
/// this type to handle any token failure; catch a subtype to handle a specific
/// category:
///
/// - [TokenExpired]: past the validity window
/// - [TokenMalformed]: HMAC mismatch, non-canonical encoding or unparseable structure
/// - [TokenAlreadyUsed]: consumption rejected (the token is already blocked)
/// - [TokenDepleted]: recycle rejected (the retry budget is exhausted)
///
/// Programming errors (invalid arguments) are raised as `IllegalArgumentException`
/// and environment/internal failures as `IllegalStateException`; neither is a
/// token condition, so they are deliberately outside this hierarchy.
///
/// The hierarchy extends Jackson's [DatabindException], a `RuntimeException`:
/// Jackson rethrows that type as is from a bean property deserializer and wraps
/// any other runtime exception, so a token decoded as a field of a bean fails
/// with the same type as one decoded through [MessageAuthenticationOps].
public abstract sealed class MessageAuthenticationError extends DatabindException
        permits TokenExpired, TokenMalformed, TokenAlreadyUsed, TokenDepleted {

    protected MessageAuthenticationError(String message) {
        super(message);
    }
}
