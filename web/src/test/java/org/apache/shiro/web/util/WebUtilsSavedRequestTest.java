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

import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.shiro.SecurityUtils;
import org.apache.shiro.lang.codec.Base64;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.util.ThreadContext;
import org.apache.shiro.web.filter.AccessControlFilter;
import org.apache.shiro.web.mgt.CookieRememberMeManager;
import org.apache.shiro.web.mgt.DefaultWebSecurityManager;
import org.apache.shiro.web.session.mgt.DefaultWebSessionManager;
import org.apache.shiro.web.subject.WebSubject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.mockito.ArgumentCaptor;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@Execution(ExecutionMode.SAME_THREAD)
class WebUtilsSavedRequestTest {

    private DefaultWebSecurityManager securityManager;
    private CookieRememberMeManager rememberMeManager;
    private HttpServletRequest request;
    private HttpServletResponse response;

    @BeforeEach
    void setUp() {
        System.clearProperty(WebUtils.SAVE_REQUEST_IN_SESSION);
        WebUtils.reloadSystemProperties();

        securityManager = new DefaultWebSecurityManager();
        securityManager.setSessionManager(new DefaultWebSessionManager());
        rememberMeManager = (CookieRememberMeManager) securityManager.getRememberMeManager();
        ThreadContext.bind(securityManager);

        request = mock(HttpServletRequest.class);
        response = mock(HttpServletResponse.class);
        when(request.getMethod()).thenReturn("GET");
        when(request.getContextPath()).thenReturn("");
        when(request.getRequestURI()).thenReturn("/app/protected");
        when(request.getQueryString()).thenReturn("tab=settings");
        when(request.isSecure()).thenReturn(true);

        Subject subject = new WebSubject.Builder(securityManager, request, response).buildWebSubject();
        ThreadContext.bind(subject);
    }

    @AfterEach
    void tearDown() {
        System.clearProperty(WebUtils.SAVE_REQUEST_IN_SESSION);
        WebUtils.reloadSystemProperties();
        ThreadContext.unbindSubject();
        ThreadContext.unbindSecurityManager();
        if (securityManager != null) {
            securityManager.destroy();
        }
    }

    @Test
    void saveRequestStoresEncryptedCookieWithoutCreatingSession() {
        WebUtils.saveRequest(request, response);

        assertNull(SecurityUtils.getSubject().getSession(false));
        String header = captureSetCookieHeader();
        assertTrue(header.startsWith(WebUtils.SAVED_REQUEST_KEY + "="));
        assertTrue(header.contains("HttpOnly"));
        assertTrue(header.contains("Secure"));
        assertFalse(header.contains("/app/protected"));

        String cookieValue = extractCookieValue(header);
        when(request.getCookies()).thenReturn(new Cookie[] {new Cookie(WebUtils.SAVED_REQUEST_KEY, cookieValue)});

        SavedRequest restored = WebUtils.getSavedRequest(request);
        assertNotNull(restored);
        assertEquals("GET", restored.getMethod());
        assertEquals("/app/protected", restored.getRequestURI());
        assertEquals("tab=settings", restored.getQueryString());
        assertEquals("/app/protected?tab=settings", restored.getRequestUrl());
    }

    @Test
    void getAndClearAndRedirectReadsCookieAndClearsIt() throws Exception {
        WebUtils.saveRequest(request, response);
        String cookieValue = extractCookieValue(captureSetCookieHeader());
        when(request.getCookies()).thenReturn(new Cookie[] {new Cookie(WebUtils.SAVED_REQUEST_KEY, cookieValue)});
        when(response.encodeRedirectURL("/app/protected?tab=settings")).thenReturn("/app/protected?tab=settings");

        WebUtils.redirectToSavedRequest(request, response, "/home");

        verify(response).sendRedirect("/app/protected?tab=settings");
        ArgumentCaptor<String> headers = ArgumentCaptor.forClass(String.class);
        verify(response, atLeastOnce()).addHeader(eq("Set-Cookie"), headers.capture());
        String lastCookieHeader = headers.getAllValues().get(headers.getAllValues().size() - 1);
        assertTrue(lastCookieHeader.contains("deleteMe"));
        assertTrue(lastCookieHeader.contains("Max-Age=0"));
        assertNull(SecurityUtils.getSubject().getSession(false));
    }

    @Test
    void tamperedCookieIsIgnored() {
        String garbage = Base64.encodeToString("not-valid-ciphertext".getBytes(StandardCharsets.UTF_8));
        when(request.getCookies()).thenReturn(new Cookie[] {new Cookie(WebUtils.SAVED_REQUEST_KEY, garbage)});

        assertNull(WebUtils.getSavedRequest(request));
    }

    @Test
    void legacyPathOnlyCookieAndUnsafeUriHandling() {
        String plainPath = rememberMeManager.getCipherService()
                .encrypt("/app/home?view=1".getBytes(StandardCharsets.UTF_8),
                        rememberMeManager.getEncryptionCipherKey())
                .toBase64();
        when(request.getCookies()).thenReturn(new Cookie[] {new Cookie(WebUtils.SAVED_REQUEST_KEY, plainPath)});

        SavedRequest restored = WebUtils.getSavedRequest(request);
        assertNotNull(restored);
        assertEquals("GET", restored.getMethod());
        assertEquals("/app/home?view=1", restored.getRequestUrl());

        String protocolRelative = rememberMeManager.getCipherService()
                .encrypt("GET\n//evil.example.com".getBytes(StandardCharsets.UTF_8),
                        rememberMeManager.getEncryptionCipherKey())
                .toBase64();
        when(request.getCookies()).thenReturn(new Cookie[] {new Cookie(WebUtils.SAVED_REQUEST_KEY, protocolRelative)});
        assertNull(WebUtils.getSavedRequest(request));
    }

    @Test
    void fallsBackToSessionWhenNoCipherIsAvailable() {
        securityManager.setRememberMeManager(null);

        WebUtils.saveRequest(request, response);

        verify(response, never()).addHeader(eq("Set-Cookie"), startsWith(WebUtils.SAVED_REQUEST_KEY + "="));
        assertNotNull(SecurityUtils.getSubject().getSession(false));
        SavedRequest restored = WebUtils.getAndClearSavedRequest(request, response);
        assertNotNull(restored);
        assertEquals("/app/protected?tab=settings", restored.getRequestUrl());
        assertNull(SecurityUtils.getSubject().getSession().getAttribute(WebUtils.SAVED_REQUEST_KEY));
    }

    @Test
    void usesSessionWhenSaveRequestInSessionSwitchIsEnabled() {
        System.setProperty(WebUtils.SAVE_REQUEST_IN_SESSION, "true");
        WebUtils.reloadSystemProperties();
        assertTrue(WebUtils.isSaveRequestInSession());

        WebUtils.saveRequest(request, response);

        verify(response, never()).addHeader(eq("Set-Cookie"), startsWith(WebUtils.SAVED_REQUEST_KEY + "="));
        assertNotNull(SecurityUtils.getSubject().getSession(false));
        SavedRequest restored = WebUtils.getSavedRequest(request);
        assertNotNull(restored);
        assertEquals("/app/protected?tab=settings", restored.getRequestUrl());
    }

    @Test
    void accessControlFilterUsesCookieWithoutCreatingSession() throws Exception {
        var filter = new AccessControlFilter() {
            @Override
            protected boolean isAccessAllowed(ServletRequest req, ServletResponse res, Object mappedValue) {
                return false;
            }

            @Override
            protected boolean onAccessDenied(ServletRequest req, ServletResponse res) {
                return false;
            }

            void triggerSaveAndRedirect(ServletRequest req, ServletResponse res) throws Exception {
                saveRequestAndRedirectToLogin(req, res);
            }
        };
        filter.setLoginUrl("/login");
        when(response.encodeRedirectURL("/login")).thenReturn("/login");

        filter.triggerSaveAndRedirect(request, response);

        assertNull(SecurityUtils.getSubject().getSession(false));
        assertTrue(captureSetCookieHeader().startsWith(WebUtils.SAVED_REQUEST_KEY + "="));
        verify(response).sendRedirect("/login");
    }

    @Test
    void saveRequestFallsBackToSessionWhenEncryptionFails() {
        var rmm = (CookieRememberMeManager) securityManager.getRememberMeManager();
        rmm.setEncryptionCipherKey(new byte[] {1, 2, 3});

        WebUtils.saveRequest(request, response);

        verify(response, never()).addHeader(eq("Set-Cookie"), startsWith(WebUtils.SAVED_REQUEST_KEY + "="));
        assertNotNull(SecurityUtils.getSubject().getSession(false));
        assertNotNull(WebUtils.getSavedRequest(request));
    }

    @Test
    void getAndClearSavedRequestWithoutResponseClearsCookieViaWebSubject() {
        WebUtils.saveRequest(request, response);
        String encoded = extractCookieValue(captureSetCookieHeader());

        when(request.getCookies()).thenReturn(new Cookie[] {new Cookie(WebUtils.SAVED_REQUEST_KEY, encoded)});

        SavedRequest cleared = WebUtils.getAndClearSavedRequest(request);
        assertNotNull(cleared);
        assertEquals("/app/protected", cleared.getRequestURI());
        verify(response, atLeastOnce()).addHeader(eq("Set-Cookie"), startsWith(WebUtils.SAVED_REQUEST_KEY + "=deleteMe"));
    }

    @Test
    void rejectsBackslashProtocolRelativeUriInCookiePayload() {
        var rmm = (CookieRememberMeManager) securityManager.getRememberMeManager();
        byte[] encrypted = rmm.getCipherService()
                .encrypt("GET\n/\\evil.example.com".getBytes(StandardCharsets.UTF_8), rmm.getEncryptionCipherKey())
                .getBytes();
        String encoded = Base64.encodeToString(encrypted);

        when(request.getCookies()).thenReturn(new Cookie[] {new Cookie(WebUtils.SAVED_REQUEST_KEY, encoded)});

        assertNull(WebUtils.getSavedRequest(request));
    }

    private String captureSetCookieHeader() {
        ArgumentCaptor<String> captor = ArgumentCaptor.forClass(String.class);
        verify(response, atLeastOnce()).addHeader(eq("Set-Cookie"), captor.capture());
        return captor.getValue();
    }

    private String extractCookieValue(String setCookieHeader) {
        int start = (WebUtils.SAVED_REQUEST_KEY + "=").length();
        int end = setCookieHeader.indexOf(';', start);
        return end >= 0 ? setCookieHeader.substring(start, end) : setCookieHeader.substring(start);
    }
}
