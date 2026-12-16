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

import static org.apache.shiro.ee.filters.FormResubmitSupport.getPostData;
import static org.apache.shiro.ee.filters.FormResubmitSupport.isUnloadRequest;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import java.io.BufferedReader;
import java.io.StringReader;
import java.util.HashMap;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.shiro.ee.filters.AuthenticationFilterDelegate.MethodsFromFilter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * OmniFaces {@code @ViewScoped} unload requests must not become the saved request
 */
@ExtendWith(MockitoExtension.class)
class UnloadRequestTest {
    @Mock
    private HttpServletRequest request;
    @Mock
    private HttpServletResponse response;
    @Mock
    private ServletContext servletContext;
    @Mock
    private MethodsFromFilter methods;

    @Test
    void unloadHeaderDoesNotReadBody() throws Exception {
        when(request.getMethod()).thenReturn("POST");
        when(request.getHeader("OmniFaces-Event")).thenReturn("unload");

        assertThat(isUnloadRequest(request)).isTrue();
        verify(request, never()).getReader();
    }

    @Test
    void unloadInBodyOnly() throws Exception {
        postBody("omnifaces.event=unload&id=abc&jakarta.faces.ViewState=123");

        assertThat(isUnloadRequest(request)).isTrue();
    }

    @Test
    void regularFormKeepsItsBody() throws Exception {
        String body = "note=note&note%3Atext=Replayed+note&jakarta.faces.ViewState=123";
        postBody(body);

        assertThat(isUnloadRequest(request)).isFalse();
        assertThat(getPostData(request)).isEqualTo(body);
        verify(request, times(1)).getReader();
    }

    @Test
    void getIsNotUnload() {
        when(request.getMethod()).thenReturn("GET");

        assertThat(isUnloadRequest(request)).isFalse();
    }

    @Test
    void unloadIsAnsweredWithNoContent() throws Exception {
        when(request.getMethod()).thenReturn("POST");
        when(request.getHeader("OmniFaces-Event")).thenReturn("unload");

        new AuthenticationFilterDelegate(methods).saveRequestAndRedirectToLogin(request, response);

        verify(response).setStatus(HttpServletResponse.SC_NO_CONTENT);
        verify(response, never()).addCookie(any());
        verify(response, never()).sendRedirect(any());
        verifyNoInteractions(methods);
    }

    private void postBody(String body) throws Exception {
        var attributes = new HashMap<String, Object>();
        when(request.getMethod()).thenReturn("POST");
        when(request.getContentType()).thenReturn("application/x-www-form-urlencoded");
        when(request.getServletContext()).thenReturn(servletContext);
        when(request.getReader()).thenReturn(new BufferedReader(new StringReader(body)));
        when(request.getAttribute(anyString())).thenAnswer(inv -> attributes.get(inv.<String>getArgument(0)));
        doAnswer(inv -> attributes.put(inv.getArgument(0), inv.getArgument(1)))
                .when(request).setAttribute(anyString(), any());
    }
}
