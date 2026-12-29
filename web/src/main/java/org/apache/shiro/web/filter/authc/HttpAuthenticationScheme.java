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

/**
 * Pluggable HTTP authentication scheme used by {@link HttpAuthenticationFilter} to recognize
 * incoming {@code Authorization} headers, build {@link AuthenticationToken}s, and format
 * {@code WWW-Authenticate} challenge headers.
 *
 * @since 3.1.0
 */
public interface HttpAuthenticationScheme {

    /**
     * Returns the HTTP authentication scheme name (for example {@code BASIC} or {@code Bearer}).
     *
     * @return the scheme name
     */
    String getName();

    /**
     * Returns {@code true} if the given {@code Authorization} header value should be handled by
     * this scheme.
     *
     * @param authzHeader the raw {@code Authorization} header value, may be {@code null}
     * @return {@code true} if this scheme supports the header
     */
    boolean supports(String authzHeader);

    /**
     * Creates an {@link AuthenticationToken} from the given {@code Authorization} header and request.
     *
     * @param authzHeader the raw {@code Authorization} header value, may be {@code null}
     * @param request     the incoming servlet request
     * @param response    the outgoing servlet response
     * @param rememberMe  whether remember-me is enabled for the request
     * @param host        the originating host name or IP address
     * @return an {@link AuthenticationToken} representing the submitted credentials
     */
    AuthenticationToken createToken(String authzHeader, ServletRequest request, ServletResponse response,
                                      boolean rememberMe, String host);

    /**
     * Formats the {@code WWW-Authenticate} challenge header value for this scheme.
     *
     * @param applicationName the configured application/realm name
     * @return the formatted challenge header value
     */
    default String getChallengeHeaderValue(String applicationName) {
        return getName() + " realm=\"" + applicationName + "\"";
    }
}
