/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.shiro.aspectj;

import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import org.aspectj.lang.JoinPoint;
import org.aspectj.lang.annotation.Aspect;
import org.aspectj.lang.annotation.Before;
import org.aspectj.lang.annotation.Pointcut;
import org.aspectj.lang.annotation.RequiredTypes;

import java.util.List;

/**
 * Enforces the JSR-250 security annotations {@code @RolesAllowed}, {@code @PermitAll} and {@code @DenyAll}
 * on woven classes.
 * <p>
 * Shiro also recognizes them on interfaces and superclasses, and in composed annotations.
 * Only woven when {@code jakarta.annotation} is present on the classpath.
 * <p>
 * Every woven method is checked, see {@link ShiroAnnotationAuthorizingAspect} for how to limit the weaving scope.
 */
@Aspect
@RequiredTypes({
    "jakarta.annotation.security.RolesAllowed",
    "jakarta.annotation.security.PermitAll",
    "jakarta.annotation.security.DenyAll"
})
public class Jsr250AnnotationAuthorizingAspect {

    private static final String POINTCUT_EXPRESSION =
            "execution(@jakarta.annotation.security.RolesAllowed * *(..)) || "
                    + "execution(* (@jakarta.annotation.security.RolesAllowed *).*(..)) || "
                    + "execution(@jakarta.annotation.security.PermitAll * *(..)) || "
                    + "execution(* (@jakarta.annotation.security.PermitAll *).*(..)) || "
                    + "execution(@jakarta.annotation.security.DenyAll * *(..)) || "
                    + "execution(* (@jakarta.annotation.security.DenyAll *).*(..))";

    private final AspectjAnnotationsAuthorizingMethodInterceptor interceptor =
            new AspectjAnnotationsAuthorizingMethodInterceptor(
                    List.of(RolesAllowed.class, PermitAll.class, DenyAll.class));

    @Pointcut(POINTCUT_EXPRESSION)
    void anyJsr250AnnotatedMethod() {
    }

    // A pointcut only sees annotations on the method or class itself, so it cannot tell whether a method
    // inherits one. Match every method of the application and let AnnotationHierarchy decide.
    // Shiro's own classes are excluded so that Shiro does not check itself.
    @Pointcut("execution(* *(..)) && !within(org.apache.shiro..*)")
    void applicationMethod() {
    }

    @Before("anyJsr250AnnotatedMethod() || applicationMethod()")
    public void executeAnnotatedMethod(JoinPoint thisJoinPoint) throws Throwable {
        if (interceptor.requiresAuthorization(thisJoinPoint)) {
            interceptor.performBeforeInterception(thisJoinPoint);
        }
    }
}
