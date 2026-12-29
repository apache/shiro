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
import jakarta.servlet.http.HttpServletRequest;
import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.authc.UsernamePasswordToken;
import org.apache.shiro.lang.codec.Base64;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * {@link HttpAuthenticationScheme} implementation for HTTP Basic authentication.
 *
 * @since 2.1
 */
public class BasicHttpAuthenticationScheme implements HttpAuthenticationScheme {

    private static final Logger LOGGER = LoggerFactory.getLogger(BasicHttpAuthenticationScheme.class);

    private String name = HttpServletRequest.BASIC_AUTH;

    @Override
    public String getName() {
        return name;
    }

    /**
     * Sets the HTTP Basic scheme name used for header matching and challenges.
     *
     * @param name the scheme name (defaults to {@code BASIC})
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
            return new UsernamePasswordToken("", "", false, host);
        }

        String[] authTokens = authzHeader.trim().split("\\s+", 2);
        if (authTokens.length < 2) {
            return new UsernamePasswordToken("", "", false, host);
        }

        String decoded;
        try {
            decoded = Base64.decodeToString(authTokens[1]);
        } catch (IllegalArgumentException e) {
            LOGGER.debug("Unable to Base64 decode Basic authentication header", e);
            return new UsernamePasswordToken("", "", false, host);
        }

        String[] prinCred = decoded.split(":", 2);
        String username = prinCred.length > 0 ? prinCred[0] : "";
        String password = prinCred.length > 1 ? prinCred[1] : "";
        return new UsernamePasswordToken(username, password, false, host);
    }

    @Override
    public String getChallengeHeaderValue(String applicationName) {
        return getName() + " realm=\"" + applicationName + "\"";
    }
}
