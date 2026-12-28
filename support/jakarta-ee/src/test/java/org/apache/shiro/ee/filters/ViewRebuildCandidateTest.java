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

import static jakarta.faces.application.StateManager.STATE_SAVING_METHOD_CLIENT;
import static jakarta.faces.application.StateManager.STATE_SAVING_METHOD_PARAM_NAME;
import static org.apache.shiro.ee.filters.FormResubmitSupport.FORM_URL_ENCODED;
import static org.apache.shiro.ee.filters.FormResubmitSupport.SAME_ORIGIN;
import static org.apache.shiro.ee.filters.FormResubmitSupport.SEC_FETCH_SITE;
import static org.apache.shiro.ee.filters.FormResubmitSupport.isViewRebuildCandidate;
import static org.apache.shiro.ee.filters.FormResubmitSupport.isFormUrlEncoded;
import static org.apache.shiro.ee.filters.FormResubmitSupport.isSavableForm;
import static org.apache.shiro.ee.listeners.EnvironmentLoaderListener.FORM_RESUBMIT_ANONYMOUS_DISABLED_PARAM;
import static org.apache.shiro.ee.listeners.EnvironmentLoaderListener.FORM_RESUBMIT_DISABLED_PARAM;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import org.apache.shiro.ee.filters.FormResubmitSupport.HttpMethod;
import org.apache.shiro.subject.Subject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

/**
 * Rebuilding expired views without a login flow for remembered and anonymous subjects
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class ViewRebuildCandidateTest {
    @Mock
    private HttpServletRequest request;
    @Mock
    private ServletContext servletContext;
    @Mock
    private Subject subject;

    @BeforeEach
    void anonymousSameOriginFormPostWithExpiredSession() {
        when(request.getServletContext()).thenReturn(servletContext);
        when(request.getMethod()).thenReturn(HttpMethod.POST);
        when(request.getContentType()).thenReturn(FORM_URL_ENCODED + "; charset=UTF-8");
        when(request.getHeader(SEC_FETCH_SITE)).thenReturn(SAME_ORIGIN);
        when(request.getRequestedSessionId()).thenReturn("expired-session-id");
        when(subject.isAuthenticated()).thenReturn(false);
        when(subject.isRemembered()).thenReturn(false);
    }

    @Test
    void anonymousExpiredSessionAllowsViewRebuild() {
        assertThat(isViewRebuildCandidate(subject, request)).isTrue();
    }

    @Test
    void anonymousWithoutPriorSessionDoesNotAllowViewRebuild() {
        when(request.getRequestedSessionId()).thenReturn(null);
        assertThat(isViewRebuildCandidate(subject, request)).isFalse();
    }

    @Test
    void rememberedAllowsViewRebuildEvenWithoutPriorSession() {
        when(request.getRequestedSessionId()).thenReturn(null);
        when(subject.isRemembered()).thenReturn(true);
        assertThat(isViewRebuildCandidate(subject, request)).isTrue();
    }

    @Test
    void anonymousViewRebuildCanBeDisabled() {
        when(servletContext.getAttribute(FORM_RESUBMIT_ANONYMOUS_DISABLED_PARAM)).thenReturn(Boolean.TRUE);
        assertThat(isViewRebuildCandidate(subject, request)).isFalse();
    }

    @Test
    void anonymousDisablingKeepsRememberedViewRebuild() {
        when(servletContext.getAttribute(FORM_RESUBMIT_ANONYMOUS_DISABLED_PARAM)).thenReturn(Boolean.TRUE);
        when(subject.isRemembered()).thenReturn(true);
        assertThat(isViewRebuildCandidate(subject, request)).isTrue();
    }

    @Test
    void globalDisablingStopsAllViewRebuilds() {
        when(servletContext.getAttribute(FORM_RESUBMIT_DISABLED_PARAM)).thenReturn(Boolean.TRUE);
        assertThat(isViewRebuildCandidate(subject, request)).isFalse();
        when(subject.isRemembered()).thenReturn(true);
        assertThat(isViewRebuildCandidate(subject, request)).isFalse();
    }

    @Test
    void clientStateSavingNeedsNoViewRebuild() {
        when(servletContext.getInitParameter(STATE_SAVING_METHOD_PARAM_NAME)).thenReturn(STATE_SAVING_METHOD_CLIENT);
        assertThat(isViewRebuildCandidate(subject, request)).isFalse();
    }

    @Test
    void getDoesNotAllowViewRebuild() {
        when(request.getMethod()).thenReturn(HttpMethod.GET);
        assertThat(isViewRebuildCandidate(subject, request)).isFalse();
    }

    @Test
    void crossSitePostDoesNotAllowViewRebuild() {
        when(request.getHeader(SEC_FETCH_SITE)).thenReturn("cross-site");
        assertThat(isViewRebuildCandidate(subject, request)).isFalse();
    }

    @Test
    void nonFormContentDoesNotAllowViewRebuild() {
        when(request.getContentType()).thenReturn("application/json");
        assertThat(isViewRebuildCandidate(subject, request)).isFalse();
        when(request.getContentType()).thenReturn("multipart/form-data; boundary=xyz");
        assertThat(isViewRebuildCandidate(subject, request)).isFalse();
    }

    @Test
    void formContentTypeDetection() {
        when(request.getContentType()).thenReturn(null);
        assertThat(isFormUrlEncoded(request)).isFalse();
        when(request.getContentType()).thenReturn("Application/X-WWW-Form-UrlEncoded");
        assertThat(isFormUrlEncoded(request)).isTrue();
        when(request.getContentType()).thenReturn(" " + FORM_URL_ENCODED + " ;charset=ISO-8859-1");
        assertThat(isFormUrlEncoded(request)).isTrue();
    }

    @Test
    void multipartUploadIsNeverSavedForLoginFlow() {
        assertThat(isSavableForm(request)).isTrue();
        when(request.getContentType()).thenReturn("multipart/form-data; boundary=xyz");
        assertThat(isSavableForm(request)).isFalse();
        when(request.getContentType()).thenReturn(FORM_URL_ENCODED);
        when(request.getMethod()).thenReturn(HttpMethod.GET);
        assertThat(isSavableForm(request)).isFalse();
        when(request.getMethod()).thenReturn(HttpMethod.POST);
        when(request.getHeader(SEC_FETCH_SITE)).thenReturn("cross-site");
        assertThat(isSavableForm(request)).isFalse();
    }
}
