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

import static org.apache.shiro.ee.filters.FormResubmitSupport.isUnloadRequest;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.shiro.ee.filters.AuthenticationFilterDelegate.MethodsFromFilter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.apache.shiro.ee.filters.FormResubmitSupport.HttpMethod;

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
    private MethodsFromFilter methods;

    @Test
    void regularPostIsNotUnload() throws Exception {
        when(request.getMethod()).thenReturn(HttpMethod.POST);

        assertThat(isUnloadRequest(request)).isFalse();
        verify(request, never()).getReader();
    }

    @Test
    void unloadIsAnsweredWithNoContent() throws Exception {
        when(request.getMethod()).thenReturn(HttpMethod.POST);
        when(request.getQueryString()).thenReturn("a=b&omnifaces.event=unload");

        new AuthenticationFilterDelegate(methods).saveRequestAndRedirectToLogin(request, response);

        verify(request, never()).getReader();
        verify(response).setStatus(HttpServletResponse.SC_NO_CONTENT);
        verifyNoMoreInteractions(response);
        verifyNoInteractions(methods);
    }
}
