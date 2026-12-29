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
package org.apache.shiro.web.filter.authc;

import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.authc.BearerToken;

/**
 * {@link HttpAuthenticationScheme} implementation for HTTP Bearer token authentication.
 *
 * @since 2.1
 */
public class BearerHttpAuthenticationScheme implements HttpAuthenticationScheme {

    private static final String BEARER = "Bearer";

    private String name = BEARER;

    @Override
    public String getName() {
        return name;
    }

    /**
     * Sets the HTTP Bearer scheme name used for header matching and challenges.
     *
     * @param name the scheme name (defaults to {@code Bearer})
     */
    public void setName(String name) {
        this.name = name;
    }

    @Override
    public boolean supports(String authzHeader) {
        if (authzHeader == null || name == null) {
            return false;
        }
        String[] tokens = authzHeader.trim().split("\\s+", 2);
        return tokens.length > 0 && tokens[0].equalsIgnoreCase(name);
    }

    @Override
    public AuthenticationToken createToken(String authzHeader, ServletRequest request, ServletResponse response) {
        String host = request != null ? request.getRemoteHost() : null;
        if (authzHeader == null || authzHeader.isEmpty()) {
            return new BearerToken("", host);
        }

        String[] authTokens = authzHeader.trim().split("\\s+", 2);
        String token = authTokens.length >= 2 && authTokens[1] != null ? authTokens[1] : "";
        return new BearerToken(token, host);
    }

    @Override
    public String getChallengeHeaderValue(String applicationName) {
        return getName() + " realm=\"" + applicationName + "\"";
    }
}
