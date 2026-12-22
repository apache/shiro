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

import static org.apache.shiro.ee.filters.FormResubmitSupport.ORIGIN;
import static org.apache.shiro.ee.filters.FormResubmitSupport.SEC_FETCH_SITE;
import static org.apache.shiro.web.filter.authz.SslFilter.DEFAULT_HTTPS_PORT;
import static org.apache.shiro.web.filter.authz.SslFilter.HTTPS_SCHEME;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import org.apache.shiro.ee.filters.FormResubmitSupport.HttpMethod;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.shiro.subject.Subject;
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
 * POST-only logout accepts same-origin requests only
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class LogoutFilterTest {
    @Mock
    private HttpServletRequest request;
    @Mock
    private HttpServletResponse response;
    @Mock
    private ServletContext servletContext;
    @Mock
    private Subject subject;

    private final LogoutFilter filter = new LogoutFilter() {
        @Override
        protected void issueRedirect(ServletRequest request, ServletResponse response, String redirectUrl) {
        }
    };

    @BeforeEach
    void postOnlyLogout() {
        ThreadContext.bind(subject);
        filter.setPostOnlyLogout(true);
        when(request.getServletContext()).thenReturn(servletContext);
        when(request.getMethod()).thenReturn(HttpMethod.POST);
        when(request.getScheme()).thenReturn(HTTPS_SCHEME);
        when(request.getServerName()).thenReturn("example.com");
        when(request.getServerPort()).thenReturn(DEFAULT_HTTPS_PORT);
    }

    @AfterEach
    void unbindSubject() {
        ThreadContext.unbindSubject();
    }

    @Test
    void crossSitePostIsForbidden() throws Exception {
        when(request.getHeader(SEC_FETCH_SITE)).thenReturn("cross-site");
        assertThat(filter.preHandle(request, response)).isFalse();
        verify(response).setStatus(HttpServletResponse.SC_FORBIDDEN);
        verify(subject, never()).logout();
    }

    @Test
    void postWithoutOriginHeadersIsForbidden() throws Exception {
        assertThat(filter.preHandle(request, response)).isFalse();
        verify(response).setStatus(HttpServletResponse.SC_FORBIDDEN);
        verify(subject, never()).logout();
    }

    @Test
    void sameOriginPostLogsOut() throws Exception {
        when(request.getHeader(ORIGIN)).thenReturn("https://example.com");
        filter.preHandle(request, response);
        verify(subject).logout();
    }

    @Test
    void getIsStillMethodNotAllowed() throws Exception {
        when(request.getMethod()).thenReturn(HttpMethod.GET);
        assertThat(filter.preHandle(request, response)).isFalse();
        verify(response).setStatus(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
        verify(subject, never()).logout();
    }
}
