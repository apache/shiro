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
package org.apache.shiro.ee.listeners;

import java.util.Collections;
import java.util.Set;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.SessionCookieConfig;
import jakarta.servlet.SessionTrackingMode;
import org.apache.shiro.web.env.WebEnvironment;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;
import org.omnifaces.util.Faces;

import static org.apache.shiro.ee.listeners.EnvironmentLoaderListener.FORM_RESUBMIT_MAX_SIZE_PARAM;
import static org.apache.shiro.ee.listeners.EnvironmentLoaderListener.SHIRO_EE_DISABLE_SECURE_SESSION_COOKIE_PARAM;
import static org.apache.shiro.ee.listeners.EnvironmentLoaderListener.SHIRO_EE_ENABLE_URL_SESSION_TRACKING_PARAM;
import static org.apache.shiro.ee.listeners.EnvironmentLoaderListener.SHIRO_EE_SESSION_TRACKING_CONFIGURATION_DISABLED_PARAM;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class EnvironmentLoaderListenerTest {
    @Mock
    private ServletContext context;
    @Mock
    private SessionCookieConfig cookieConfig;
    @Mock
    private MockedStatic<Faces> faces;

    private final EnvironmentLoaderListener listener = new EnvironmentLoaderListener() {
        @Override
        public WebEnvironment initEnvironment(ServletContext servletContext) {
            return null;
        }
    };

    @BeforeEach
    void setUp() {
        lenient().when(context.getInitParameter(SHIRO_EE_SESSION_TRACKING_CONFIGURATION_DISABLED_PARAM)).thenReturn("true");
    }

    @Test
    void productionEnforcesSecureCookieByDefault() {
        faces.when(Faces::hasContext).thenReturn(true);
        faces.when(Faces::isDevelopment).thenReturn(false);
        assertSecureCookieEnforced();
    }

    @Test
    void developmentDoesNotEnforceSecureCookieByDefault() {
        faces.when(Faces::hasContext).thenReturn(true);
        faces.when(Faces::isDevelopment).thenReturn(true);

        assertSecureCookieNotEnforced();
    }

    @Test
    void noFacesContextEnforcesSecureCookieByDefault() {
        faces.when(Faces::hasContext).thenReturn(false);
        assertSecureCookieEnforced();
        faces.verify(Faces::isDevelopment, never());
    }

    @Test
    void productionHonorsOptOut() {
        lenient().when(context.getInitParameter(SHIRO_EE_DISABLE_SECURE_SESSION_COOKIE_PARAM)).thenReturn("true");
        faces.when(Faces::isDevelopment).thenReturn(false);

        assertSecureCookieNotEnforced();
        faces.verifyNoInteractions();
    }

    @Test
    void unmodifiableEffectiveSessionTrackingModesAreCopiedBeforeChanging() {
        lenient().when(context.getInitParameter(SHIRO_EE_SESSION_TRACKING_CONFIGURATION_DISABLED_PARAM)).thenReturn("false");
        when(context.getEffectiveSessionTrackingModes()).thenReturn(Collections.unmodifiableSet(
                Set.of(SessionTrackingMode.COOKIE, SessionTrackingMode.URL)));
        faces.when(Faces::hasContext).thenReturn(false);
        when(context.getSessionCookieConfig()).thenReturn(cookieConfig);

        listener.contextInitialized(new ServletContextEvent(context));

        verify(context).setSessionTrackingModes(Set.of(SessionTrackingMode.COOKIE));
    }

    @Test
    void urlSessionTrackingCanBeEnabledWithUnmodifiableEffectiveModes() {
        lenient().when(context.getInitParameter(SHIRO_EE_SESSION_TRACKING_CONFIGURATION_DISABLED_PARAM)).thenReturn("false");
        lenient().when(context.getInitParameter(SHIRO_EE_ENABLE_URL_SESSION_TRACKING_PARAM)).thenReturn("true");
        when(context.getEffectiveSessionTrackingModes()).thenReturn(Collections.unmodifiableSet(
                Set.of(SessionTrackingMode.COOKIE)));
        faces.when(Faces::hasContext).thenReturn(false);
        when(context.getSessionCookieConfig()).thenReturn(cookieConfig);

        listener.contextInitialized(new ServletContextEvent(context));

        verify(context).setSessionTrackingModes(Set.of(SessionTrackingMode.COOKIE, SessionTrackingMode.URL));
    }

    @Test
    void negativeFormResubmitMaxSizeFailsDeployment() {
        lenient().when(context.getInitParameter(FORM_RESUBMIT_MAX_SIZE_PARAM)).thenReturn("-1");
        var event = new ServletContextEvent(context);
        assertThatIllegalArgumentException().isThrownBy(() -> listener.contextInitialized(event))
                .withMessageContaining(FORM_RESUBMIT_MAX_SIZE_PARAM);
    }

    private void assertSecureCookieEnforced() {
        when(context.getSessionCookieConfig()).thenReturn(cookieConfig);
        listener.contextInitialized(new ServletContextEvent(context));
        verify(cookieConfig).setSecure(true);
    }

    private void assertSecureCookieNotEnforced() {
        listener.contextInitialized(new ServletContextEvent(context));
        verify(context, never()).getSessionCookieConfig();
    }
}
