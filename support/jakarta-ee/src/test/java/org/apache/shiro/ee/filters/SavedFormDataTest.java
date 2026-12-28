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
import static org.apache.shiro.ee.filters.FormResubmitSupport.SHIRO_FORM_DATA_KEY;
import static org.apache.shiro.ee.filters.FormResubmitSupport.getSavedFormDataKey;
import static org.apache.shiro.ee.filters.FormResubmitSupport.hasSavedFormData;
import static org.apache.shiro.ee.filters.FormResubmitSupport.isFormDataDiscarded;
import static org.apache.shiro.ee.filters.Forms.DISCARD_FORM_DATA_PARAMETER;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.times;
import java.io.BufferedReader;
import java.io.StringReader;
import java.util.UUID;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.shiro.cache.MemoryConstrainedCacheManager;
import org.apache.shiro.ee.listeners.EnvironmentLoaderListener;
import org.apache.shiro.mgt.DefaultSecurityManager;
import org.apache.shiro.util.ThreadContext;
import org.apache.shiro.web.mgt.CookieRememberMeManager;
import org.apache.shiro.web.util.WebUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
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
class SavedFormDataTest {
    private static final int SMALL_FORM_SIZE = 100;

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
        when(servletContext.getAttribute("org.apache.shiro.form-resubmit.secure-cookies")).thenReturn(Boolean.TRUE);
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
        when(servletContext.getAttribute("org.apache.shiro.form-resubmit.secure-cookies")).thenReturn(Boolean.TRUE);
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

    private String unauthenticatedPost(int size) throws Exception {
        String formData = "a=" + "x".repeat(size - "a=".length());
        when(request.getMethod()).thenReturn("POST");
        when(request.getContentType()).thenReturn("application/x-www-form-urlencoded");
        when(request.getHeader("Sec-Fetch-Site")).thenReturn("same-origin");
        when(request.getContextPath()).thenReturn("");
        when(servletContext.getContextPath()).thenReturn("");
        when(request.getContentLengthLong()).thenReturn(-1L);
        when(request.getReader()).thenReturn(new BufferedReader(new StringReader(formData)));
        return formData;
    }

    private void assertNotSaved() throws Exception {
        assertThat(securityManager.getCacheManager().getCache(FORM_DATA_CACHE).size()).isZero();
        verify(response, never()).addCookie(any());
        verify(response).sendRedirect(startsWith("/login"));
    }

    @Test
    void formDataUpToTheLimitIsSaved() throws Exception {
        String formData = unauthenticatedPost(EnvironmentLoaderListener.getFormResubmitMaxSize(servletContext));
        FormResubmitSupport.savePostDataForResubmit(request, response, "/login");
        assertThat(securityManager.getCacheManager().getCache(FORM_DATA_CACHE).values()).containsExactly(formData);
        verify(response).addCookie(any());
        verify(response).sendRedirect(startsWith("/login"));
    }

    @Test
    void formDataOverTheLimitIsNotSaved() throws Exception {
        unauthenticatedPost(EnvironmentLoaderListener.getFormResubmitMaxSize(servletContext) + 1);
        FormResubmitSupport.savePostDataForResubmit(request, response, "/login");
        assertNotSaved();
    }

    @Test
    void formDataOverTheConfiguredLimitIsNotSaved() throws Exception {
        when(servletContext.getAttribute("org.apache.shiro.form-resubmit.max-size")).thenReturn(SMALL_FORM_SIZE - 1);
        unauthenticatedPost(SMALL_FORM_SIZE);
        FormResubmitSupport.savePostDataForResubmit(request, response, "/login");
        assertNotSaved();
    }

    @Test
    void contentLengthOverTheLimitIsNotRead() throws Exception {
        int size = EnvironmentLoaderListener.getFormResubmitMaxSize(servletContext) + 1;
        unauthenticatedPost(size);
        when(request.getContentLengthLong()).thenReturn((long) size);
        FormResubmitSupport.savePostDataForResubmit(request, response, "/login");
        verify(request, never()).getReader();
        assertNotSaved();
    }

    @Test
    void formDataIsNotReadWithoutCacheManager() throws Exception {
        unauthenticatedPost(SMALL_FORM_SIZE);
        securityManager.setCacheManager(null);
        FormResubmitSupport.savePostDataForResubmit(request, response, "/login");
        verify(request, never()).getReader();
        verify(response).sendRedirect(startsWith("/login"));
    }
}
