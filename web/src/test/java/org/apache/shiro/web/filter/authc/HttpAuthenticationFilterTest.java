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
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.shiro.authc.AuthenticationException;
import org.apache.shiro.authc.AuthenticationInfo;
import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.authc.BearerToken;
import org.apache.shiro.authc.SimpleAuthenticationInfo;
import org.apache.shiro.authc.UsernamePasswordToken;
import org.apache.shiro.config.Ini;
import org.apache.shiro.lang.codec.Base64;
import org.apache.shiro.mgt.DefaultSecurityManager;
import org.apache.shiro.realm.AuthenticatingRealm;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.test.SecurityManagerTestSupport;
import org.apache.shiro.web.env.IniWebEnvironment;
import org.apache.shiro.web.filter.mgt.FilterChainResolver;
import org.apache.shiro.web.filter.mgt.PathMatchingFilterChainResolver;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class HttpAuthenticationFilterTest extends SecurityManagerTestSupport {

    private HttpServletRequest request;
    private HttpServletResponse response;
    private HttpAuthenticationFilter filter;

    @BeforeEach
    void setUp() {
        request = mock(HttpServletRequest.class);
        response = mock(HttpServletResponse.class);
        filter = new HttpAuthenticationFilter();
        filter.setApplicationName("MyApp");
        filter.setSchemes(List.of(
                new BasicHttpAuthenticationScheme(),
                new BearerHttpAuthenticationScheme()
        ));
    }

    @Test
    void multiSchemeFilterDispatchesTokensAndEmitsMultipleChallenges() {
        when(request.getHeader(HttpAuthenticationFilter.AUTHORIZATION_HEADER)).thenReturn("Basic " + encodeBasic("bob:secret"));
        assertTrue(filter.isLoginAttempt(request, response));
        UsernamePasswordToken upToken = assertInstanceOf(
                UsernamePasswordToken.class,
                filter.createToken(request, response)
        );
        assertEquals("bob", upToken.getUsername());

        when(request.getHeader(HttpAuthenticationFilter.AUTHORIZATION_HEADER)).thenReturn("Bearer tok-123");
        assertTrue(filter.isLoginAttempt(request, response));
        BearerToken bearerToken = assertInstanceOf(
                BearerToken.class,
                filter.createToken(request, response)
        );
        assertEquals("tok-123", bearerToken.getToken());

        when(request.getHeader(HttpAuthenticationFilter.AUTHORIZATION_HEADER)).thenReturn("Digest foo");
        assertFalse(filter.isLoginAttempt(request, response));

        assertFalse(filter.sendChallenge(request, response));
        verify(response).setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        verify(response).addHeader(HttpAuthenticationFilter.AUTHENTICATE_HEADER, "BASIC realm=\"MyApp\"");
        verify(response).addHeader(HttpAuthenticationFilter.AUTHENTICATE_HEADER, "Bearer realm=\"MyApp\"");

        filter.setSchemes(List.of());
        assertEquals(1, filter.getSchemes().size());
        assertInstanceOf(BasicHttpAuthenticationScheme.class, filter.getSchemes().get(0));
    }

    @Test
    void iniConfigWiresMultipleSchemesIntoHttpAuthenticationFilter() {
        Ini ini = new Ini();
        ini.load("""
                [main]
                basic = org.apache.shiro.web.filter.authc.BasicHttpAuthenticationScheme
                bearer = org.apache.shiro.web.filter.authc.BearerHttpAuthenticationScheme

                authcHttp = org.apache.shiro.web.filter.authc.HttpAuthenticationFilter
                authcHttp.schemes = $basic, $bearer

                [urls]
                /api/** = authcHttp
                """);

        IniWebEnvironment env = new IniWebEnvironment();
        env.setIni(ini);
        env.init();
        FilterChainResolver resolver = env.getFilterChainResolver();

        PathMatchingFilterChainResolver pathResolver =
                assertInstanceOf(PathMatchingFilterChainResolver.class, resolver);
        var resolved = pathResolver.getFilterChainManager().getFilters().get("authcHttp");
        HttpAuthenticationFilter httpFilter = assertInstanceOf(HttpAuthenticationFilter.class, resolved);
        assertEquals(2, httpFilter.getSchemes().size());
        assertInstanceOf(BasicHttpAuthenticationScheme.class, httpFilter.getSchemes().get(0));
        assertInstanceOf(BearerHttpAuthenticationScheme.class, httpFilter.getSchemes().get(1));
    }

    @Test
    void onAccessDeniedAuthenticatesAndChallengesAcrossSchemes() {
        DefaultSecurityManager securityManager = new DefaultSecurityManager(new MultiSchemeTestRealm());
        try {
            Subject basicSubject = new Subject.Builder(securityManager).buildSubject();
            runWithSubject(basicSubject, subject -> {
                when(request.getHeader(HttpAuthenticationFilter.AUTHORIZATION_HEADER))
                        .thenReturn("Basic " + encodeBasic("alice:secret"));
                assertTrue(filter.onAccessDenied(request, response));
                assertTrue(subject.isAuthenticated());
                assertEquals("alice", subject.getPrincipal());
            });

            Subject bearerSubject = new Subject.Builder(securityManager).buildSubject();
            runWithSubject(bearerSubject, subject -> {
                when(request.getHeader(HttpAuthenticationFilter.AUTHORIZATION_HEADER))
                        .thenReturn("Bearer valid-token");
                assertTrue(filter.onAccessDenied(request, response));
                assertTrue(subject.isAuthenticated());
                assertEquals("valid-token", subject.getPrincipal());
            });

            Subject failingSubject = new Subject.Builder(securityManager).buildSubject();
            runWithSubject(failingSubject, subject -> {
                when(request.getHeader(HttpAuthenticationFilter.AUTHORIZATION_HEADER))
                        .thenReturn("Basic " + encodeBasic("alice:wrong"));
                assertFalse(filter.onAccessDenied(request, response));
                assertFalse(subject.isAuthenticated());
            });

            verify(response).setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            verify(response).addHeader(HttpAuthenticationFilter.AUTHENTICATE_HEADER, "BASIC realm=\"MyApp\"");
            verify(response).addHeader(HttpAuthenticationFilter.AUTHENTICATE_HEADER, "Bearer realm=\"MyApp\"");
        } finally {
            destroy(securityManager);
        }
    }

    @Test
    void configuredSchemesHonorRememberMeAndHostOverrides() {
        HttpAuthenticationFilter customFilter = new HttpAuthenticationFilter() {
            @Override
            protected boolean isRememberMe(ServletRequest req) {
                return true;
            }

            @Override
            protected String getHost(ServletRequest req) {
                return "192.0.2.10";
            }
        };
        customFilter.setSchemes(List.of(
                new BasicHttpAuthenticationScheme(),
                new BearerHttpAuthenticationScheme()
        ));

        when(request.getHeader(HttpAuthenticationFilter.AUTHORIZATION_HEADER))
                .thenReturn("Basic " + encodeBasic("bob:secret"));
        UsernamePasswordToken upToken = assertInstanceOf(
                UsernamePasswordToken.class,
                customFilter.createToken(request, response)
        );
        assertTrue(upToken.isRememberMe());
        assertEquals("192.0.2.10", upToken.getHost());

        when(request.getHeader(HttpAuthenticationFilter.AUTHORIZATION_HEADER))
                .thenReturn("Bearer tok-123");
        BearerToken bearerToken = assertInstanceOf(
                BearerToken.class,
                customFilter.createToken(request, response)
        );
        assertEquals("192.0.2.10", bearerToken.getHost());
    }

    private static String encodeBasic(String credentials) {
        return Base64.encodeToString(credentials.getBytes(StandardCharsets.UTF_8));
    }

    private static final class MultiSchemeTestRealm extends AuthenticatingRealm {

        @Override
        public boolean supports(AuthenticationToken token) {
            return token instanceof UsernamePasswordToken || token instanceof BearerToken;
        }

        @Override
        protected AuthenticationInfo doGetAuthenticationInfo(AuthenticationToken token) throws AuthenticationException {
            if (token instanceof UsernamePasswordToken upToken
                    && "alice".equals(upToken.getUsername())
                    && Arrays.equals("secret".toCharArray(), upToken.getPassword())) {
                return new SimpleAuthenticationInfo("alice", "secret".toCharArray(), getName());
            }
            if (token instanceof BearerToken bearerToken && "valid-token".equals(bearerToken.getToken())) {
                return new SimpleAuthenticationInfo("valid-token", "valid-token", getName());
            }
            return null;
        }
    }
}
