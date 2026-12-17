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

import static org.apache.shiro.ee.filters.FormAuthenticationFilter.LOGIN_PREDICATE_ATTR_NAME;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.shiro.ee.filters.Forms.FallbackPredicate;
import org.apache.shiro.mgt.DefaultSecurityManager;
import org.apache.shiro.util.ThreadContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

/**
 * Where the login continues when there is no saved request
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class FormAuthenticationFilterTest {
    private static final FallbackPredicate ALWAYS_FALLBACK = (path, request) -> true;

    @Mock
    private HttpServletRequest request;
    @Mock
    private HttpServletResponse response;
    @Mock
    private ServletContext servletContext;
    private final FormAuthenticationFilter filter = new FormAuthenticationFilter();

    @BeforeEach
    void setUp() {
        ThreadContext.bind(new DefaultSecurityManager());
        when(request.getServletContext()).thenReturn(servletContext);
        when(request.getContextPath()).thenReturn("/myapp");
        when(request.getRequestURI()).thenReturn("/myapp/login.xhtml");
        when(request.getRequestURL()).thenReturn(new StringBuffer("https://example.com/myapp/login.xhtml"));
        when(request.getAttribute(LOGIN_PREDICATE_ATTR_NAME)).thenReturn(ALWAYS_FALLBACK);
    }

    @AfterEach
    void tearDown() {
        ThreadContext.unbindSecurityManager();
    }

    @Test
    void fallbackIsSuccessUrl() throws Exception {
        filter.setSuccessUrl("/user/");
        filter.onLoginSuccess(null, null, request, response);
        verify(response).sendRedirect("/myapp/user/");
    }

    @Test
    void absoluteSuccessUrl() throws Exception {
        filter.setSuccessUrl("https://example.com/home");
        filter.onLoginSuccess(null, null, request, response);
        verify(response).sendRedirect("https://example.com/home");
    }
}
