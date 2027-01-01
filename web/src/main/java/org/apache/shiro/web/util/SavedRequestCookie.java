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
package org.apache.shiro.web.util;

import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.shiro.SecurityUtils;
import org.apache.shiro.crypto.CryptoException;
import org.apache.shiro.lang.codec.Base64;
import org.apache.shiro.lang.util.StringUtils;
import org.apache.shiro.mgt.AbstractRememberMeManager;
import org.apache.shiro.mgt.DefaultSecurityManager;
import org.apache.shiro.mgt.SecurityManager;
import org.apache.shiro.web.filter.AccessControlFilter;
import org.apache.shiro.web.servlet.Cookie;
import org.apache.shiro.web.servlet.SimpleCookie;
import org.apache.shiro.web.session.mgt.DefaultWebSessionManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Optional;

/**
 * Encrypts, decrypts, and validates {@link SavedRequest} targets stored in HTTP cookies.
 *
 * @since 3.1.0
 */
public final class SavedRequestCookie {

    private static final Logger LOGGER = LoggerFactory.getLogger(SavedRequestCookie.class);
    private static final int MAX_COOKIE_LENGTH = 3800;
    private static final String CLEARED_ATTR = SavedRequestCookie.class.getName() + ".CLEARED";

    private final AbstractRememberMeManager rememberMeManager;

    private SavedRequestCookie(AbstractRememberMeManager rememberMeManager) {
        this.rememberMeManager = rememberMeManager;
    }

    public static Optional<SavedRequestCookie> resolve() {
        SecurityManager sm = SecurityUtils.getSecurityManager();
        if (SecurityUtils.isSecurityManagerTypeOf(sm, DefaultSecurityManager.class)) {
            DefaultSecurityManager dsm = SecurityUtils.getSecurityManager(DefaultSecurityManager.class);
            if (dsm.getRememberMeManager() instanceof AbstractRememberMeManager rmm
                    && rmm.getCipherService() != null) {
                return Optional.of(new SavedRequestCookie(rmm));
            }
        }
        return Optional.empty();
    }

    public Optional<byte[]> encrypt(byte[] plaintext) {
        byte[] key = rememberMeManager.getEncryptionCipherKey();
        if (plaintext == null || key == null) {
            return Optional.empty();
        }
        try {
            return Optional.of(rememberMeManager.getCipherService().encrypt(plaintext, key).getBytes());
        } catch (CryptoException e) {
            LOGGER.debug("Failed to encrypt", e);
            return Optional.empty();
        }
    }

    public Optional<String> encrypt(String plaintext) {
        return plaintext == null
                ? Optional.empty()
                : encrypt(plaintext.getBytes(StandardCharsets.UTF_8)).map(Base64::encodeToString);
    }

    public Optional<String> decrypt(byte[] encrypted) {
        byte[] key = rememberMeManager.getDecryptionCipherKey();
        if (encrypted == null || key == null) {
            return Optional.empty();
        }
        try {
            return Optional.of(new String(
                    rememberMeManager.getCipherService().decrypt(encrypted, key).getClonedBytes(),
                    StandardCharsets.UTF_8));
        } catch (CryptoException e) {
            LOGGER.debug("Failed to decrypt", e);
            return Optional.empty();
        }
    }

    public Optional<String> decrypt(String encoded) {
        if (!StringUtils.hasText(encoded)) {
            return Optional.empty();
        }
        try {
            // Jakarta EE writes saved-request cookies via OmniFaces Servlets, which URL-encodes cookie values
            String raw = encoded.indexOf('%') >= 0 ? URLDecoder.decode(encoded, StandardCharsets.UTF_8) : encoded;
            return decrypt(Base64.decode(raw));
        } catch (IllegalArgumentException e) {
            LOGGER.debug("Failed to decode", e);
            return Optional.empty();
        }
    }

    public static Optional<SavedRequest> read(HttpServletRequest request) {
        if (Boolean.TRUE.equals(request.getAttribute(CLEARED_ATTR))) {
            return Optional.empty();
        }
        String encoded = cookieTemplate().readValue(request, null);
        if (!StringUtils.hasText(encoded) || Cookie.DELETED_COOKIE_VALUE.equals(encoded)) {
            return Optional.empty();
        }
        return resolve()
                .flatMap(cookie -> cookie.decrypt(encoded))
                .flatMap(decrypted -> normalize(decrypted, request));
    }

    public static Optional<SavedRequest> normalize(String savedRequest, HttpServletRequest request) {
        if (!StringUtils.hasText(savedRequest)) {
            return Optional.empty();
        }
        try {
            URI uri = URI.create(savedRequest);
            String rawPath = uri.getRawPath();
            if (rawPath == null || !rawPath.startsWith("/")) {
                // opaque URI (mailto:, javascript:), or relative / empty path
                return Optional.empty();
            }
            String path = uri.getPath();
            if (!path.equals(WebUtils.normalize(path)) || path.indexOf('\\') >= 0) {
                // reject anything non-canonical: "//", "/./", "/../", and traversal
                // above root (normalize returns null there, so equals() is false)
                return Optional.empty();
            }
            String contextPath = WebUtils.getContextPath(request);
            if (contextPath != null && !contextPath.isEmpty()
                    && !path.equals(contextPath) && !path.startsWith(contextPath + "/")) {
                return Optional.empty();
            }
            return Optional.of(new SavedRequest(AccessControlFilter.GET_METHOD, rawPath, uri.getRawQuery()));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    public static int cookieAge(ServletRequest request, SecurityManager securityManager) {
        DefaultWebSessionManager nativeSessionManager = WebUtils.getNativeSessionManager(securityManager);
        if (nativeSessionManager != null) {
            return (int) Duration.ofMillis(nativeSessionManager.getGlobalSessionTimeout()).toSeconds();
        }
        ServletContext servletContext = request.getServletContext();
        if (servletContext != null) {
            try {
                return (int) Duration.ofMinutes(servletContext.getSessionTimeout()).toSeconds();
            } catch (NoSuchMethodError noSuchMethodError) {
                // Older servers (e.g. Jetty 9.x) do not support getSessionTimeout() at all
                LOGGER.debug("ServletContext.getSessionTimeout() not supported", noSuchMethodError);
            }
        }
        return (int) Duration.ofHours(1).toSeconds();
    }

    static boolean save(HttpServletRequest request, HttpServletResponse response) {
        if (request.getRequestURI() == null) {
            return false;
        }
        Optional<String> encrypted = resolve()
                .flatMap(cookie -> cookie.encrypt(new SavedRequest(request).getRequestUrl()))
                .filter(value -> value.length() <= MAX_COOKIE_LENGTH);
        if (encrypted.isEmpty()) {
            return false;
        }
        request.removeAttribute(CLEARED_ATTR);
        Cookie cookie = cookieTemplate();
        cookie.setValue(encrypted.get());
        cookie.setMaxAge(cookieAge(request, SecurityUtils.getSecurityManager()));
        cookie.saveTo(request, response);
        return true;
    }

    static void clear(ServletRequest request, ServletResponse response) {
        // Mark cleared on this request so subsequent getSavedRequest calls see null even though request cookies remain unchanged
        request.setAttribute(CLEARED_ATTR, Boolean.TRUE);
        if (request instanceof HttpServletRequest httpRequest && response instanceof HttpServletResponse httpResponse) {
            Cookie cookie = cookieTemplate();
            if (cookie.readValue(httpRequest, httpResponse) != null) {
                cookie.removeFrom(httpRequest, httpResponse);
            }
        }
    }

    private static Cookie cookieTemplate() {
        SimpleCookie cookie = new SimpleCookie(WebUtils.SAVED_REQUEST_KEY);
        cookie.setSecure(true);
        return cookie;
    }
}
