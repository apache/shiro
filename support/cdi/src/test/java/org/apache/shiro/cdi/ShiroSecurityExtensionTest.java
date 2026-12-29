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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import jakarta.enterprise.context.Dependent;
import jakarta.enterprise.inject.build.compatible.spi.ClassConfig;
import jakarta.enterprise.lang.model.AnnotationInfo;
import jakarta.enterprise.lang.model.AnnotationMember;
import jakarta.enterprise.lang.model.declarations.ClassInfo;

import org.apache.shiro.authz.annotation.RequiresPermissions;
import org.apache.shiro.authz.annotation.RequiresRoles;
import org.apache.shiro.authz.aop.AuthorizingAnnotationHandler;
import org.apache.shiro.authz.aop.AuthorizingAnnotationHandler.AuthorizationConfigPolicy;
import org.apache.shiro.config.ConfigurationException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ResourceLock("AuthorizationConfigPolicy.strictParsing")
class ShiroSecurityExtensionTest {
    @RequiresRoles({})
    interface EmptyRoles {
    }

    @RequiresPermissions({})
    static class EmptyPermissionsBase {
    }

    @Dependent
    static class EmptyRolesBean implements EmptyRoles {
    }

    @Dependent
    static class EmptyPermissionsBean extends EmptyPermissionsBase {
    }

    private boolean strictParsing;

    @BeforeEach
    void savePolicy() {
        strictParsing = AuthorizationConfigPolicy.isStrictParsing();
        AuthorizationConfigPolicy.setStrictParsing(false);
    }

    @AfterEach
    void restorePolicy() {
        AuthorizationConfigPolicy.setStrictParsing(strictParsing);
    }

    @Test
    void inheritedEmptyRolesAndPermissionsFollowSharedAuthorizationPolicy() {
        Logger logger = Logger.getLogger(AuthorizingAnnotationHandler.class.getName());
        var handler = new CapturingHandler();
        handler.setLevel(Level.ALL);
        logger.addHandler(handler);
        try {
            var rolesConfig = classConfig(EmptyRolesBean.class);
            var permsConfig = classConfig(EmptyPermissionsBean.class);
            assertThatCode(() -> new ShiroSecurityExtension().addInheritedSecurity(rolesConfig))
                    .doesNotThrowAnyException();
            assertThatCode(() -> new ShiroSecurityExtension().addInheritedSecurity(permsConfig))
                    .doesNotThrowAnyException();
            verify(rolesConfig).addAnnotation(ShiroSecureAnnotation.class);
            verify(permsConfig).addAnnotation(ShiroSecureAnnotation.class);
            assertThat(handler.records()).hasSize(2)
                    .allSatisfy(record -> assertThat(record.getLevel()).isEqualTo(Level.WARNING));

            AuthorizationConfigPolicy.setStrictParsing(true);
            assertThatExceptionOfType(ConfigurationException.class)
                    .isThrownBy(() -> new ShiroSecurityExtension().addInheritedSecurity(classConfig(EmptyRolesBean.class)));
            assertThatExceptionOfType(ConfigurationException.class)
                    .isThrownBy(() -> new ShiroSecurityExtension().addInheritedSecurity(classConfig(EmptyPermissionsBean.class)));
        } finally {
            logger.removeHandler(handler);
        }
    }

    private static ClassConfig classConfig(Class<?> beanClass) {
        var info = classInfo(beanClass);
        var config = mock(ClassConfig.class);
        when(config.info()).thenReturn(info);
        return config;
    }

    private static ClassInfo classInfo(Class<?> type) {
        var superClass = type.getSuperclass();
        var superInfo = superClass != null && superClass != Object.class ? classInfo(superClass) : null;
        var interfaces = Arrays.stream(type.getInterfaces())
                .map(ShiroSecurityExtensionTest::classInfo)
                .toList();
        var annotations = annotationsOf(type.getDeclaredAnnotations());
        var info = mock(ClassInfo.class);
        when(info.name()).thenReturn(type.getName());
        when(info.superClassDeclaration()).thenReturn(superInfo);
        when(info.superInterfacesDeclarations()).thenReturn(interfaces);
        when(info.annotations()).thenReturn(annotations);
        when(info.methods()).thenReturn(List.of());
        return info;
    }

    private static Collection<AnnotationInfo> annotationsOf(Annotation[] annotations) {
        return Arrays.stream(annotations)
                .map(ShiroSecurityExtensionTest::annotationInfo)
                .toList();
    }

    private static AnnotationInfo annotationInfo(Annotation annotation) {
        var declaration = mock(ClassInfo.class);
        when(declaration.name()).thenReturn(annotation.annotationType().getName());
        when(declaration.annotations()).thenReturn(List.of());
        AnnotationMember value = null;
        if (annotation instanceof RequiresRoles roles) {
            value = stringArrayMember(roles.value());
        } else if (annotation instanceof RequiresPermissions perms) {
            value = stringArrayMember(perms.value());
        }
        var info = mock(AnnotationInfo.class);
        when(info.name()).thenReturn(annotation.annotationType().getName());
        when(info.declaration()).thenReturn(declaration);
        if (value != null) {
            when(info.value()).thenReturn(value);
        }
        return info;
    }

    private static AnnotationMember stringArrayMember(String[] values) {
        var elements = Arrays.stream(values)
                .map(value -> {
                    var element = mock(AnnotationMember.class);
                    when(element.asString()).thenReturn(value);
                    return element;
                })
                .toList();
        var member = mock(AnnotationMember.class);
        when(member.asArray()).thenReturn(elements);
        return member;
    }

    private static final class CapturingHandler extends Handler {
        private final List<LogRecord> records = new ArrayList<>();

        List<LogRecord> records() {
            return records;
        }

        @Override
        public void publish(LogRecord record) {
            records.add(record);
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
        }
    }
}
