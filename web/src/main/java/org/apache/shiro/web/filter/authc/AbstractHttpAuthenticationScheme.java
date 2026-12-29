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

import java.util.Objects;

/**
 * Base {@link HttpAuthenticationScheme} implementation handling scheme naming and
 * {@code Authorization} header parsing.
 *
 * @since 3.1.0
 */
public abstract class AbstractHttpAuthenticationScheme implements HttpAuthenticationScheme {

    private String name;

    protected AbstractHttpAuthenticationScheme(String name) {
        this.name = Objects.requireNonNull(name, "name must not be null");
    }

    @Override
    public String getName() {
        return name;
    }

    /**
     * Sets the HTTP authentication scheme name used for header matching and challenges.
     *
     * @param name the scheme name
     */
    public void setName(String name) {
        this.name = Objects.requireNonNull(name, "name must not be null");
    }

    @Override
    public boolean supports(String authzHeader) {
        return authzHeader != null && parseHeader(authzHeader)[0].equalsIgnoreCase(name);
    }

    @Override
    public AuthenticationToken createToken(String authzHeader, ServletRequest request, ServletResponse response,
                                             boolean rememberMe, String host) {
        String credentials = "";
        if (authzHeader != null) {
            String[] tokens = parseHeader(authzHeader);
            if (tokens.length > 1) {
                credentials = tokens[1];
            }
        }
        return createToken(credentials, rememberMe, host);
    }

    /**
     * Creates an {@link AuthenticationToken} from the parsed credentials portion of the
     * {@code Authorization} header.
     *
     * @param credentials the credentials following the scheme name, or {@code ""} if absent
     * @param rememberMe  whether remember-me is enabled for the request
     * @param host        the originating host name or IP address
     * @return the constructed {@link AuthenticationToken}
     */
    protected abstract AuthenticationToken createToken(String credentials, boolean rememberMe, String host);

    private static String[] parseHeader(String authzHeader) {
        return authzHeader.trim().split("\\s+", 2);
    }
}
