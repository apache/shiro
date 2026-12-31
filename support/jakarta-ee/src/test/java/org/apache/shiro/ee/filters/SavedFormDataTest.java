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

import static org.apache.shiro.ee.filters.FormResubmitSupport.FORM_DATA_CACHE;
import static org.apache.shiro.ee.filters.FormResubmitSupport.FORM_URL_ENCODED;
import static org.apache.shiro.ee.filters.FormResubmitSupport.SAME_ORIGIN;
import static org.apache.shiro.ee.filters.FormResubmitSupport.SEC_FETCH_SITE;
import static org.apache.shiro.ee.filters.FormResubmitSupport.SHIRO_FORM_DATA_KEY;
import static org.apache.shiro.ee.filters.FormResubmitSupport.getSavedFormDataKey;
import static org.apache.shiro.ee.filters.FormResubmitSupport.hasSavedFormData;
import static org.apache.shiro.ee.filters.FormResubmitSupport.isFormDataDiscarded;
import static org.apache.shiro.ee.filters.Forms.DISCARD_FORM_DATA_PARAMETER;
import static org.apache.shiro.ee.listeners.EnvironmentLoaderListener.FORM_RESUBMIT_MAX_SIZE_PARAM;
import static org.apache.shiro.ee.listeners.EnvironmentLoaderListener.FORM_RESUBMIT_SECURE_COOKIES;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.times;
import java.util.UUID;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.shiro.ee.filters.FormResubmitSupport.HttpMethod;
import org.apache.shiro.cache.MemoryConstrainedCacheManager;
import org.apache.shiro.mgt.DefaultSecurityManager;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.util.ThreadContext;
import org.apache.shiro.web.mgt.CookieRememberMeManager;
import org.apache.shiro.web.mgt.DefaultWebSecurityManager;
import org.apache.shiro.web.subject.WebSubject;
import org.apache.shiro.web.util.SavedRequest;
import org.apache.shiro.web.util.WebUtils;
import java.net.HttpCookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.parallel.Isolated;
import org.mockito.Mock;
import org.mockito.ArgumentCaptor;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

/**
 * Login-page view of saved form data: whether any is waiting, and the user's choice to discard it
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
@Isolated("Uses System Properties and Static Security Manager")
class SavedFormDataTest {
    @Mock
    private HttpServletRequest request;
    @Mock
    private ServletContext servletContext;
    @Mock
    private HttpServletResponse response;
    private final DefaultSecurityManager securityManager = new DefaultSecurityManager();

    @BeforeEach
    void bindSecurityManager() {
        when(request.getServletContext()).thenReturn(servletContext);
        securityManager.setCacheManager(new MemoryConstrainedCacheManager());
        ThreadContext.bind(securityManager);
    }

    @AfterEach
    void unbindSecurityManager() {
        ThreadContext.unbindSecurityManager();
    }

    private void savedFormDataCookie(String value) {
        when(request.getCookies()).thenReturn(new Cookie[] {new Cookie(SHIRO_FORM_DATA_KEY, value)});
    }

    @Test
    void nothingSavedWithoutCookie() {
        assertThat(getSavedFormDataKey(request)).isNull();
        assertThat(hasSavedFormData(request)).isFalse();
    }

    @Test
    void malformedCookieIsIgnored() {
        savedFormDataCookie("not-a-uuid");
        assertThat(getSavedFormDataKey(request)).isNull();
        assertThat(hasSavedFormData(request)).isFalse();
    }

    @Test
    void savedOnlyWhileFormDataIsCached() {
        var key = UUID.randomUUID();
        savedFormDataCookie(key.toString());
        assertThat(getSavedFormDataKey(request)).isEqualTo(key);
        assertThat(hasSavedFormData(request)).as("stale cookie").isFalse();
        securityManager.getCacheManager().getCache(FORM_DATA_CACHE).put(key, "firstName=Jack");
        assertThat(hasSavedFormData(request)).isTrue();
    }

    @Test
    void discardOnlyWhenAsked() {
        assertThat(isFormDataDiscarded(request)).as("no checkbox").isFalse();
        when(request.getParameter(DISCARD_FORM_DATA_PARAMETER)).thenReturn("on");
        assertThat(isFormDataDiscarded(request)).as("checked checkbox").isTrue();
        when(request.getParameter(DISCARD_FORM_DATA_PARAMETER)).thenReturn("false");
        assertThat(isFormDataDiscarded(request)).isFalse();
    }

    @Test
    void savedRequestDeletionMatchesThePlainCookieEvenWithSecureFormCookies() throws Exception {
        securityManager.setRememberMeManager(new CookieRememberMeManager());
        when(servletContext.getAttribute(FORM_RESUBMIT_SECURE_COOKIES)).thenReturn(Boolean.TRUE);
        when(servletContext.getContextPath()).thenReturn("/myapp");
        when(servletContext.getSessionTimeout()).thenReturn(1);
        when(request.getContextPath()).thenReturn("/myapp");
        when(request.getRequestURI()).thenReturn("/myapp/form");
        FormResubmitSupport.saveRequest(request, response, false);
        var cookies = ArgumentCaptor.forClass(Cookie.class);
        verify(response).addCookie(cookies.capture());
        Cookie saved = cookies.getValue();
        when(request.getCookies()).thenReturn(new Cookie[] {saved});
        FormResubmitSupport.redirectToSaved(request, response, (path, req) -> false, "/", false);
        verify(response, times(2)).addCookie(cookies.capture());
        Cookie deleted = cookies.getValue();
        assertThat(saved.getName()).isEqualTo(WebUtils.SAVED_REQUEST_KEY);
        assertThat(saved.getMaxAge()).isPositive();
        assertThat(deleted.getName()).isEqualTo(saved.getName());
        assertThat(deleted.getPath()).isEqualTo(saved.getPath()).isEqualTo("/myapp");
        assertThat(deleted.getMaxAge()).isZero();
        verify(response).sendRedirect("/myapp/form");
    }

    @Test
    void savedRequestAtRootContextUsesRootCookiePath() throws Exception {
        securityManager.setRememberMeManager(new CookieRememberMeManager());
        when(servletContext.getAttribute(FORM_RESUBMIT_SECURE_COOKIES)).thenReturn(Boolean.TRUE);
        when(servletContext.getContextPath()).thenReturn("");
        when(servletContext.getSessionTimeout()).thenReturn(1);
        when(request.getContextPath()).thenReturn("");
        when(request.getRequestURI()).thenReturn("/admin/");
        FormResubmitSupport.saveRequest(request, response, false);
        var cookies = ArgumentCaptor.forClass(Cookie.class);
        verify(response).addCookie(cookies.capture());
        Cookie saved = cookies.getValue();
        when(request.getCookies()).thenReturn(new Cookie[] {saved});
        FormResubmitSupport.redirectToSaved(request, response, (path, req) -> false, "/", false);
        verify(response, times(2)).addCookie(cookies.capture());
        Cookie deleted = cookies.getValue();
        assertThat(saved.getPath()).isEqualTo("/");
        assertThat(deleted.getPath()).isEqualTo(saved.getPath());
        verify(response).sendRedirect("/admin/");
    }

    @Test
    void webAndEeShareSavedRequestCookieFormat() {
        var webSecurityManager = new DefaultWebSecurityManager();
        ThreadContext.bind(webSecurityManager);
        when(servletContext.getContextPath()).thenReturn("/myapp");
        when(servletContext.getSessionTimeout()).thenReturn(1);
        when(request.getMethod()).thenReturn(HttpMethod.GET);
        when(request.getContextPath()).thenReturn("/myapp");
        when(request.getRequestURI()).thenReturn("/myapp/orders");
        when(request.getQueryString()).thenReturn("page=2");
        when(request.isSecure()).thenReturn(true);

        Subject subject = new WebSubject.Builder(webSecurityManager, request, response).buildWebSubject();
        ThreadContext.bind(subject);
        System.setProperty(WebUtils.SAVE_REQUEST_IN_COOKIE, "true");
        try {
            WebUtils.saveRequest(request, response);
            var headers = ArgumentCaptor.forClass(String.class);
            verify(response).addHeader(org.mockito.ArgumentMatchers.eq("Set-Cookie"), headers.capture());
            String cookieValue = HttpCookie.parse(headers.getValue()).get(0).getValue();
            when(request.getCookies()).thenReturn(new Cookie[] {new Cookie(WebUtils.SAVED_REQUEST_KEY, cookieValue)});

            assertThat(FormResubmitSupport.getSavedRequest(request)).isEqualTo("/myapp/orders?page=2");

            FormResubmitSupport.saveRequest(request, response, false);
            var eeCookie = ArgumentCaptor.forClass(Cookie.class);
            verify(response).addCookie(eeCookie.capture());
            when(request.getCookies()).thenReturn(new Cookie[] {eeCookie.getValue()});

            SavedRequest restored = WebUtils.getSavedRequest(request);
            assertThat(restored).isNotNull();
            assertThat(restored.getRequestUrl()).isEqualTo("/myapp/orders?page=2");
        } finally {
            System.clearProperty(WebUtils.SAVE_REQUEST_IN_COOKIE);
            ThreadContext.unbindSubject();
            ThreadContext.bind(securityManager);
            webSecurityManager.destroy();
        }
    }

    @Test
    void oversizedFormIsNotSaved() throws Exception {
        when(request.getMethod()).thenReturn(HttpMethod.POST);
        when(request.getContentType()).thenReturn(FORM_URL_ENCODED);
        when(request.getHeader(SEC_FETCH_SITE)).thenReturn(SAME_ORIGIN);
        when(request.getContextPath()).thenReturn("");
        when(servletContext.getContextPath()).thenReturn("");
        when(servletContext.getAttribute(FORM_RESUBMIT_MAX_SIZE_PARAM)).thenReturn(1);
        var input = mock(ServletInputStream.class);
        when(input.readNBytes(1)).thenReturn("a".getBytes());
        when(input.read()).thenReturn(1);
        when(request.getInputStream()).thenReturn(input);
        FormResubmitSupport.savePostDataForResubmit(request, response, "/login");
        assertThat(securityManager.getCacheManager().getCache(FORM_DATA_CACHE).size()).isZero();
        verify(response, never()).addCookie(any());
        verify(response).sendRedirect(startsWith("/login"));
    }
}
