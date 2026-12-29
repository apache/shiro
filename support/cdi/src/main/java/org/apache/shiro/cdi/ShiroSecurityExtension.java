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

import java.lang.annotation.Annotation;
import java.util.HashSet;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.enterprise.context.NormalScope;
import jakarta.enterprise.inject.Stereotype;
import jakarta.enterprise.inject.build.compatible.spi.BuildCompatibleExtension;
import jakarta.enterprise.inject.build.compatible.spi.ClassConfig;
import jakarta.enterprise.inject.build.compatible.spi.Enhancement;
import jakarta.enterprise.inject.spi.ProcessAnnotatedType;
import jakarta.enterprise.lang.model.AnnotationInfo;
import jakarta.enterprise.lang.model.AnnotationMember;
import jakarta.enterprise.lang.model.declarations.ClassInfo;
import jakarta.inject.Scope;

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
    @ShiroSecureAnnotation
    public static class ShiroSecureAnnotated {
    }

    private static final Annotation SHIRO_SECURE = ShiroSecureAnnotated.class.getDeclaredAnnotations()[0];
    private static final Set<String> AUTH_ANNOTATION_NAMES = AuthorizationAnnotations.allTypes().stream()
            .map(Class::getName)
            .collect(Collectors.toUnmodifiableSet());

    @Enhancement(types = Object.class, withSubtypes = true, withAnnotations = {
            RequiresAuthentication.class, RequiresGuest.class, RequiresPermissions.class,
            RequiresRoles.class, RequiresUser.class, RolesAllowed.class,
            PermitAll.class, DenyAll.class})
    public void addSecurity(ClassConfig classConfig) {
        annotationsOf(classConfig.info()).forEach(ShiroSecurityExtension::validateAnnotation);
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
        var type = classConfig.info();
        boolean inheritedSecurity = Stream.concat(
                        Stream.of(type.superClassDeclaration()),
                        type.superInterfacesDeclarations().stream())
                .flatMap(parent -> hierarchy(parent, new HashSet<>()))
                .anyMatch(ShiroSecurityExtension::hasAuthorizationAnnotation);
        if (inheritedSecurity) {
            validateHierarchy(type);
            classConfig.addAnnotation(ShiroSecureAnnotation.class);
        }
    }

    /**
     * Adds the security interceptor binding to the type if a superclass or an interface is secured, and validates
     * the authorization configuration across that hierarchy. Kept for portable extensions such as EJB support.
     *
     * @param pat the type being processed
     * @param <T> type of the processed class
     */
    public static <T> void applyInheritedSecurity(ProcessAnnotatedType<T> pat) {
        Class<?> type = pat.getAnnotatedType().getJavaClass();
        if (Stream.concat(Stream.of(type.getSuperclass()), Stream.of(type.getInterfaces()))
                .filter(parent -> parent != null && parent != Object.class)
                .anyMatch(parent -> AuthorizationAnnotations.allTypes().stream()
                        .anyMatch(annotation -> AnnotationHierarchy.isPresent(parent, annotation)))) {
            AuthorizationConfigPolicy.validateHierarchy(type);
            pat.setAnnotatedType(new AnnotatedTypeWrapper<>(pat.getAnnotatedType(), SHIRO_SECURE));
        }
    }

    private static Stream<ClassInfo> hierarchy(ClassInfo type, Set<String> visited) {
        if (type == null || Object.class.getName().equals(type.name()) || !visited.add(type.name())) {
            return Stream.empty();
        }
        return Stream.concat(
                Stream.of(type),
                Stream.concat(Stream.of(type.superClassDeclaration()), type.superInterfacesDeclarations().stream())
                        .flatMap(parent -> hierarchy(parent, visited)));
    }

    private static Stream<AnnotationInfo> annotationsOf(ClassInfo type) {
        return Stream.concat(
                type.annotations().stream(),
                type.methods().stream().flatMap(method -> method.annotations().stream()));
    }

    private static Stream<AnnotationInfo> withMetaAnnotations(AnnotationInfo annotation, Set<String> visited) {
        var declaration = annotation.declaration();
        return Stream.concat(
                Stream.of(annotation),
                visited.add(declaration.name())
                        ? declaration.annotations().stream().flatMap(meta -> withMetaAnnotations(meta, visited))
                        : Stream.empty());
    }

    private static boolean hasAuthorizationAnnotation(ClassInfo type) {
        return annotationsOf(type)
                .flatMap(annotation -> withMetaAnnotations(annotation, new HashSet<>()))
                .anyMatch(annotation -> AUTH_ANNOTATION_NAMES.contains(annotation.name()));
    }

    private static void validateHierarchy(ClassInfo type) {
        hierarchy(type, new HashSet<>())
                .flatMap(ShiroSecurityExtension::annotationsOf)
                .flatMap(annotation -> withMetaAnnotations(annotation, new HashSet<>()))
                .forEach(ShiroSecurityExtension::validateAnnotation);
    }

    private static void validateAnnotation(AnnotationInfo annotation) {
        if (RequiresPermissions.class.getName().equals(annotation.name())) {
            AuthorizationConfigPolicy.validate(stringValues(annotation), "@RequiresPermissions");
        } else if (RequiresRoles.class.getName().equals(annotation.name())) {
            AuthorizationConfigPolicy.validate(stringValues(annotation), "@RequiresRoles");
        }
    }

    private static String[] stringValues(AnnotationInfo annotation) {
        return annotation.value().asArray().stream()
                .map(AnnotationMember::asString)
                .toArray(String[]::new);
    }
}
