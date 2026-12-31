/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.shiro.authc.credential;

import java.util.Optional;
import org.apache.shiro.authc.AuthenticationInfo;
import org.apache.shiro.authc.AuthenticationToken;

/**
 * Interface implemented by classes that can determine if an AuthenticationToken's provided
 * credentials matches a corresponding account's credentials stored in the system.
 *
 * <p>Simple direct comparisons are handled well by the
 * {@link SimpleCredentialsMatcher SimpleCredentialsMatcher}.  If you
 * hash user's credentials before storing them in a realm (a common practice), look at the
 * {@link HashedCredentialsMatcher HashedCredentialsMatcher} implementations,
 * as they support this scenario.
 *
 * @see SimpleCredentialsMatcher
 * @see AllowAllCredentialsMatcher
 * @since 0.1
 */
public interface CredentialsMatcher {

    /**
     * Returns {@code true} if the provided token credentials match the stored account credentials,
     * {@code false} otherwise.
     *
     * @param token the {@code AuthenticationToken} submitted during the authentication attempt
     * @param info  the {@code AuthenticationInfo} stored in the system.
     * @return {@code true} if the provided token credentials match the stored account credentials,
     * {@code false} otherwise.
     */
    boolean doCredentialsMatch(AuthenticationToken token, AuthenticationInfo info);

    /**
     * Called by a realm right before it caches the {@code info}, for example to replace a plaintext password by a hash.
     * The matcher may change the {@code info}, but its {@link #doCredentialsMatch doCredentialsMatch} method must then be
     * able to match what was stored.
     * <p/>
     * The {@code token} is not verified at this point, its credentials can be wrong.  The {@code info} may be a shared
     * instance: a realm that keeps its accounts in memory can return the same object for each attempt.
     * <p/>
     * The default implementation leaves the {@code info} unchanged.
     *
     * @param token the {@code AuthenticationToken} submitted during the authentication attempt
     * @param info  the {@code AuthenticationInfo} that is going to be cached
     * @since 3.1.0
     */
    default void beforeCaching(AuthenticationToken token, AuthenticationInfo info) {
    }

    /**
     * Create simulated credentials in case of a non-existent user trying to log in.
     *
     * <p>Implementations must make sure to use an algorithm which is also used by users, which
     * roughly takes the same amount of time as checking a real user's AuthenticationInfo.</p>
     * <p>They must also make sure to return AuthenticationInfo which can never be validated.</p>
     * @return simulated AuthenticationInfo, created for non-existent users.
     */
    default Optional<AuthenticationInfo> createSimulatedCredentials() {
        return Optional.empty();
    }
}
