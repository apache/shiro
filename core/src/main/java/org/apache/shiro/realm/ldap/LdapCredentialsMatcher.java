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
package org.apache.shiro.realm.ldap;

import org.apache.shiro.authc.AuthenticationInfo;
import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.authc.SimpleAccount;
import org.apache.shiro.authc.SimpleAuthenticationInfo;
import org.apache.shiro.authc.credential.CredentialsMatcher;
import org.apache.shiro.authc.credential.SimpleCredentialsMatcher;
import org.apache.shiro.crypto.RandomNumberGenerator;
import org.apache.shiro.crypto.SecureRandomNumberGenerator;
import org.apache.shiro.crypto.hash.Hash;
import org.apache.shiro.crypto.hash.Sha256Hash;
import org.apache.shiro.crypto.hash.SimpleHash;
import org.apache.shiro.lang.util.ByteSource;

import java.util.Optional;

/**
 * Default {@link CredentialsMatcher} of the LDAP realms.
 * <p/>
 * An LDAP realm never reads a password from the directory.  After a successful bind it returns the submitted password as
 * the account credentials, and authentication caching would keep that password in the cache.  This matcher replaces it
 * with a salted hash before the {@link AuthenticationInfo} is cached.
 * <p/>
 * The hash is deliberately much faster than the ones used for password storage, because it is computed for each
 * authentication attempt that is answered from the cache.
 *
 * @since 3.1.0
 */
public class LdapCredentialsMatcher extends SimpleCredentialsMatcher {

    private static final int DEFAULT_HASH_ITERATIONS = 1000;

    private final RandomNumberGenerator saltGenerator = new SecureRandomNumberGenerator();
    private int hashIterations = DEFAULT_HASH_ITERATIONS;

    /**
     * Returns the number of iterations used to hash a password before it is cached.
     *
     * @return the number of hash iterations
     */
    public int getHashIterations() {
        return hashIterations;
    }

    /**
     * Sets the number of iterations used to hash a password before it is cached.  The default is {@code 1000}, and values
     * below 1 are treated as 1.
     * <p/>
     * Entries that are already in the cache keep their own number of iterations and still match.
     *
     * @param hashIterations the number of hash iterations
     */
    public void setHashIterations(int hashIterations) {
        this.hashIterations = Math.max(hashIterations, 1);
    }

    @Override
    public boolean doCredentialsMatch(AuthenticationToken token, AuthenticationInfo info) {
        if (info.getCredentials() instanceof Hash hash) {
            Object submitted = getCredentials(token);
            return isByteSource(submitted) && hash.matchesPassword(ByteSource.Util.bytes(submitted));
        }
        return super.doCredentialsMatch(token, info);
    }

    /**
     * Hashes the submitted password.  Other credentials, for example the ones that a subclass of the realm has looked up,
     * are kept, and so is an info that is neither a {@link SimpleAuthenticationInfo} nor a {@link SimpleAccount}.
     */
    @Override
    public void beforeCaching(AuthenticationToken token, AuthenticationInfo info) {
        if (info instanceof SimpleAuthenticationInfo simpleInfo) {
            hashSubmittedPassword(token, info).ifPresent(simpleInfo::setCredentials);
        } else if (info instanceof SimpleAccount account) {
            hashSubmittedPassword(token, info).ifPresent(account::setCredentials);
        }
    }

    private Optional<Hash> hashSubmittedPassword(AuthenticationToken token, AuthenticationInfo info) {
        return Optional.ofNullable(getCredentials(info))
                .filter(ByteSource.Util::isCompatible)
                // an InputStream can be read only once, so the same bytes have to be compared and hashed
                .map(ByteSource.Util::bytes)
                .filter(password -> equals(getCredentials(token), password))
                .map(password -> new SimpleHash(Sha256Hash.ALGORITHM_NAME, password, saltGenerator.nextBytes(),
                        getHashIterations()));
    }
}
