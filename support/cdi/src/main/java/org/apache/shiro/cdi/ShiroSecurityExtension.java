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
package org.apache.shiro.cdi;

import java.util.stream.Stream;
import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.enterprise.context.NormalScope;
import jakarta.enterprise.inject.Stereotype;
import jakarta.enterprise.inject.build.compatible.spi.BuildCompatibleExtension;
import jakarta.enterprise.inject.build.compatible.spi.ClassConfig;
import jakarta.enterprise.inject.build.compatible.spi.Enhancement;
import jakarta.inject.Scope;

import lombok.SneakyThrows;
import org.apache.shiro.aop.AnnotationHierarchy;
import org.apache.shiro.authz.annotation.RequiresAuthentication;
import org.apache.shiro.authz.annotation.RequiresGuest;
import org.apache.shiro.authz.annotation.RequiresPermissions;
import org.apache.shiro.authz.annotation.RequiresRoles;
import org.apache.shiro.authz.annotation.RequiresUser;
import org.apache.shiro.authz.aop.AuthorizationAnnotations;
import org.apache.shiro.authz.aop.AuthorizingAnnotationHandler.AuthorizationConfigPolicy;

/**
 * Automatically apply Shiro security to all appropriate beans.
 * <p>
 * The enhancement methods run only for types that carry an authorization annotation or a bean-defining annotation
 * (a scope or a stereotype), so unrelated classes are never inspected. Of those, every type secured anywhere in
 * its hierarchy (itself, its superclasses or its interfaces) gets the interceptor binding.
 */
public class ShiroSecurityExtension implements BuildCompatibleExtension {
    @Enhancement(types = Object.class, withSubtypes = true, withAnnotations = {
            RequiresAuthentication.class, RequiresGuest.class, RequiresPermissions.class,
            RequiresRoles.class, RequiresUser.class, RolesAllowed.class,
            PermitAll.class, DenyAll.class})
    public void addSecurity(ClassConfig classConfig) {
        AuthorizationConfigPolicy.validateHierarchy(loadClass(classConfig));
        classConfig.addAnnotation(ShiroSecureAnnotation.class);
    }

    /**
     * A bean with a scope or stereotype is secured if a superclass or an interface is.
     * The bean's own annotations are not inspected, the enhancement method above already handles them.
     */
    @Enhancement(types = Object.class, withSubtypes = true, withAnnotations = {
            Scope.class, NormalScope.class, Stereotype.class})
    public void addInheritedSecurity(ClassConfig classConfig) {
        applyInheritedSecurity(classConfig);
    }

    /**
     * Adds the security interceptor binding to the type if a superclass or an interface is secured, and validates
     * the authorization configuration across that hierarchy.
     *
     * @param classConfig the type being processed
     */
    public static void applyInheritedSecurity(ClassConfig classConfig) {
        Class<?> type = loadClass(classConfig);
        if (Stream.concat(Stream.of(type.getSuperclass()), Stream.of(type.getInterfaces()))
                .filter(parent -> parent != null && parent != Object.class)
                .anyMatch(parent -> AuthorizationAnnotations.allTypes().stream()
                        .anyMatch(annotation -> AnnotationHierarchy.isPresent(parent, annotation)))) {
            AuthorizationConfigPolicy.validateHierarchy(type);
            classConfig.addAnnotation(ShiroSecureAnnotation.class);
        }
    }

    @SneakyThrows
    private static Class<?> loadClass(ClassConfig classConfig) {
        return Class.forName(classConfig.info().name(), false, Thread.currentThread().getContextClassLoader());
    }
}
