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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;

import java.net.HttpCookie;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;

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

    private static final int OVERSIZED_QUERY_LENGTH = 4096;

    private DefaultWebSecurityManager securityManager;
    private CookieRememberMeManager rememberMeManager;
    private HttpServletRequest request;
    private HttpServletResponse response;

    @BeforeEach
    void setUp() {
        System.setProperty(WebUtils.SAVE_REQUEST_IN_COOKIE, "true");
        WebUtils.reloadSystemProperties();

        securityManager = new DefaultWebSecurityManager();
        securityManager.setSessionManager(new DefaultWebSessionManager());
        rememberMeManager = (CookieRememberMeManager) securityManager.getRememberMeManager();
        ThreadContext.bind(securityManager);

        request = mock(HttpServletRequest.class);
        response = mock(HttpServletResponse.class);
        when(request.getMethod()).thenReturn("GET");
        when(request.getContextPath()).thenReturn("/app");
        when(request.getRequestURI()).thenReturn("/app/protected");
        when(request.getQueryString()).thenReturn("tab=settings");
        when(request.isSecure()).thenReturn(true);

        Subject subject = new WebSubject.Builder(securityManager, request, response).buildWebSubject();
        ThreadContext.bind(subject);
    }

    @AfterEach
    void tearDown() {
        System.clearProperty(WebUtils.SAVE_REQUEST_IN_COOKIE);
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
        assertTrue(header.contains("Max-Age="));
        assertFalse(header.contains("/app/protected"));

        stubSavedRequestCookie(extractCookieValue(header));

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
        stubSavedRequestCookie(extractCookieValue(captureSetCookieHeader()));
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
        stubSavedRequestCookie(Base64.encodeToString("not-valid-ciphertext".getBytes(StandardCharsets.UTF_8)));
        assertNull(WebUtils.getSavedRequest(request));
    }

    @ParameterizedTest
    @ValueSource(strings = {"//evil.example.com", "/\\evil.example.com", "/otherapp/secret", "https://evil.example.com/a"})
    void rejectsUnsafeUriInCookiePayload(String payload) {
        encryptAndStubSavedRequestCookie(payload);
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
    void defaultsToSessionStorageUnlessCookieOptInEnabled() throws Exception {
        System.clearProperty(WebUtils.SAVE_REQUEST_IN_COOKIE);
        WebUtils.reloadSystemProperties();
        assertFalse(WebUtils.isSaveRequestInCookie());

        AtomicBoolean legacySaveCalled = new AtomicBoolean();
        var filter = new AccessControlFilter() {
            @Override
            protected boolean isAccessAllowed(ServletRequest req, ServletResponse res, Object mappedValue) {
                return false;
            }

            @Override
            protected boolean onAccessDenied(ServletRequest req, ServletResponse res) {
                return false;
            }

            @Override
            protected void saveRequest(ServletRequest req) {
                legacySaveCalled.set(true);
                super.saveRequest(req);
            }

            void triggerSaveAndRedirect(ServletRequest req, ServletResponse res) throws Exception {
                saveRequestAndRedirectToLogin(req, res);
            }
        };
        filter.setLoginUrl("/login");
        when(response.encodeRedirectURL("/login")).thenReturn("/login");

        filter.triggerSaveAndRedirect(request, response);

        assertTrue(legacySaveCalled.get());
        verify(response, never()).addHeader(eq("Set-Cookie"), startsWith(WebUtils.SAVED_REQUEST_KEY + "="));
        assertNotNull(SecurityUtils.getSubject().getSession(false));
        SavedRequest restored = WebUtils.getSavedRequest(request);
        assertNotNull(restored);
        assertEquals("/app/protected?tab=settings", restored.getRequestUrl());
    }

    @Test
    void nonGetRequestIsNotSavedToCookieOrSession() {
        when(request.getMethod()).thenReturn("POST");

        WebUtils.saveRequest(request, response);

        verify(response, never()).addHeader(eq("Set-Cookie"), startsWith(WebUtils.SAVED_REQUEST_KEY + "="));
        assertNull(SecurityUtils.getSubject().getSession(false));
        assertNull(WebUtils.getSavedRequest(request));
    }

    @Test
    void oversizedQueryStringFallsBackToSession() {
        String longQuery = "q=" + "a".repeat(OVERSIZED_QUERY_LENGTH);
        when(request.getQueryString()).thenReturn(longQuery);

        WebUtils.saveRequest(request, response);

        verify(response, never()).addHeader(eq("Set-Cookie"), startsWith(WebUtils.SAVED_REQUEST_KEY + "="));
        assertNotNull(SecurityUtils.getSubject().getSession(false));
        SavedRequest restored = WebUtils.getSavedRequest(request);
        assertNotNull(restored);
        assertEquals("/app/protected?" + longQuery, restored.getRequestUrl());
    }

    private void stubSavedRequestCookie(String value) {
        when(request.getCookies()).thenReturn(new Cookie[] {new Cookie(WebUtils.SAVED_REQUEST_KEY, value)});
    }

    private void encryptAndStubSavedRequestCookie(String payload) {
        stubSavedRequestCookie(WebUtils.encrypt(payload, rememberMeManager));
    }

    private String captureSetCookieHeader() {
        ArgumentCaptor<String> captor = ArgumentCaptor.forClass(String.class);
        verify(response, atLeastOnce()).addHeader(eq("Set-Cookie"), captor.capture());
        return captor.getValue();
    }

    private String extractCookieValue(String setCookieHeader) {
        return HttpCookie.parse(setCookieHeader).get(0).getValue();
    }
}
