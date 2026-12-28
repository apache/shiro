/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.shiro.ee.filters;

import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.shiro.web.mgt.WebSecurityManager;
import org.apache.shiro.web.servlet.ShiroHttpServletResponse;
import org.apache.shiro.web.util.WebUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.IOException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Verifies {@link ShiroFilter} redirect rewriting preserves relative and absolute locations.
 */
@ExtendWith(MockitoExtension.class)
class ShiroFilterRedirectTest {
    @Mock
    private HttpServletRequest request;
    @Mock
    private HttpServletResponse response;
    @Mock
    private ServletContext servletContext;
    @Mock
    private WebSecurityManager securityManager;

    private final ShiroFilter filter = new ShiroFilter();
    private HttpServletResponse wrapped;

    @BeforeEach
    void setUp() {
        when(request.getServletContext()).thenReturn(servletContext);
        filter.setSecurityManager(securityManager);
        wrapped = WebUtils.toHttp(filter.prepareServletResponse(request, response, null));
    }

    @Test
    void rootRelativeLocationPrependsRequestDomain() throws IOException {
        when(request.getRequestURL()).thenReturn(new StringBuffer("http://shop.example.com/app/next"));
        wrapped.sendRedirect("/app/login");
        wrapped.sendRedirect("/");
        verify(response).sendRedirect("http://shop.example.com/app/login");
        verify(response).sendRedirect("http://shop.example.com/");
    }

    @Test
    void threeArgumentSendRedirectPrependsDomainAndPassesStatusAndFlag() throws IOException {
        when(request.getRequestURL()).thenReturn(new StringBuffer("http://shop.example.com/app/next"));
        wrapped.sendRedirect("/app/login", HttpServletResponse.SC_TEMPORARY_REDIRECT, false);
        verify(response).sendRedirect("http://shop.example.com/app/login", HttpServletResponse.SC_TEMPORARY_REDIRECT, false);
    }

    @Test
    void nonRootRelativeOrAbsoluteLocationIsUnchanged() throws IOException {
        wrapped.sendRedirect("home");
        wrapped.sendRedirect("//cdn.example.com/app/login");
        verify(response).sendRedirect("home");
        verify(response).sendRedirect("//cdn.example.com/app/login");
    }

    @Test
    void disabledRedirectHandlingLeavesRootRelativeLocationUnchanged() throws IOException {
        when(servletContext.getAttribute("org.apache.shiro.ee.redirect.disabled")).thenReturn(Boolean.TRUE);
        wrapped.sendRedirect("/app/login");
        verify(response).sendRedirect("/app/login");
    }

    @Test
    void nativeSessionsKeepShiroResponse() {
        var shiroRequest = filter.wrapServletRequest(request);
        assertThat(filter.prepareServletResponse(shiroRequest, response, null))
                .extracting("response").isInstanceOf(ShiroHttpServletResponse.class);
    }
}
