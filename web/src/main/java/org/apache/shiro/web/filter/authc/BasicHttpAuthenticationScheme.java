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

import jakarta.servlet.http.HttpServletRequest;
import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.authc.UsernamePasswordToken;
import org.apache.shiro.lang.codec.Base64;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * {@link HttpAuthenticationScheme} implementation for HTTP Basic authentication.
 *
 * @since 3.1.0
 */
public class BasicHttpAuthenticationScheme extends AbstractHttpAuthenticationScheme {

    private static final Logger LOGGER = LoggerFactory.getLogger(BasicHttpAuthenticationScheme.class);

    public BasicHttpAuthenticationScheme() {
        super(HttpServletRequest.BASIC_AUTH);
    }

    @Override
    protected AuthenticationToken createToken(String credentials, boolean rememberMe, String host) {
        String[] prinCred = decodePrincipalsAndCredentials(credentials);
        if (prinCred == null) {
            return new UsernamePasswordToken("", "", rememberMe, host);
        }
        String username = prinCred[0];
        String password = prinCred.length > 1 ? prinCred[1] : "";
        return new UsernamePasswordToken(username, password, rememberMe, host);
    }

    static String[] decodePrincipalsAndCredentials(String encoded) {
        if (encoded == null || encoded.isEmpty()) {
            return null;
        }
        try {
            return Base64.decodeToString(encoded).split(":", 2);
        } catch (IllegalArgumentException e) {
            LOGGER.debug("Unable to Base64 decode Basic authentication header", e);
            return null;
        }
    }
}
