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
package org.apache.shiro.ee.cdi;

import java.lang.annotation.Annotation;
import jakarta.enterprise.context.SessionScoped;
import jakarta.enterprise.inject.build.compatible.spi.BuildCompatibleExtension;
import jakarta.enterprise.inject.build.compatible.spi.ClassConfig;
import jakarta.enterprise.inject.build.compatible.spi.Discovery;
import jakarta.enterprise.inject.build.compatible.spi.Enhancement;
import jakarta.enterprise.inject.build.compatible.spi.MetaAnnotations;

import org.apache.shiro.cdi.ShiroSecurityExtension.ShiroSecureAnnotated;

/**
 * Entry point for Shiro Session scope CDI build-compatible extension.
 */
public class ShiroSessionScopeExtension implements BuildCompatibleExtension {
    private static final Annotation SHIRO_SECURE = ShiroSecureAnnotated.class.getDeclaredAnnotations()[0];

    @Discovery
    public void registerContexts(MetaAnnotations metaAnnotations) {
        metaAnnotations.addContext(ShiroSessionScoped.class, true, ShiroScopeContext.SessionScopeContext.class);
        metaAnnotations.addContext(ShiroFacesViewScoped.class, true, ShiroScopeContext.FacesViewScopeContext.class);
        metaAnnotations.addContext(ShiroOmniViewScoped.class, true, ShiroScopeContext.OmniViewScopeContext.class);
    }

    @Enhancement(types = Object.class, withSubtypes = true, withAnnotations = SessionScoped.class)
    public void addSessionScoped(ClassConfig classConfig) {
        replaceScope(classConfig, SessionScoped.class, ShiroSessionScoped.class);
    }

    @Enhancement(types = Object.class, withSubtypes = true, withAnnotations = jakarta.faces.view.ViewScoped.class)
    public void addFacesViewScoped(ClassConfig classConfig) {
        replaceScope(classConfig, jakarta.faces.view.ViewScoped.class, ShiroFacesViewScoped.class);
    }

    @Enhancement(types = Object.class, withSubtypes = true, withAnnotations = org.omnifaces.cdi.ViewScoped.class)
    public void addOmniViewScoped(ClassConfig classConfig) {
        replaceScope(classConfig, org.omnifaces.cdi.ViewScoped.class, ShiroOmniViewScoped.class);
    }

    private static void replaceScope(ClassConfig classConfig,
                                     Class<? extends Annotation> fromScope,
                                     Class<? extends Annotation> toScope) {
        if (classConfig.info().hasAnnotation(fromScope)) {
            classConfig.removeAnnotation(annotation -> annotation.name().equals(fromScope.getName()))
                    .addAnnotation(toScope)
                    .addAnnotation(SHIRO_SECURE);
        }
    }
}
