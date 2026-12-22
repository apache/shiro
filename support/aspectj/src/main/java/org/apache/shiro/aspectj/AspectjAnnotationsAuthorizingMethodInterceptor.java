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

import org.apache.shiro.aop.AnnotationHierarchy;
import org.apache.shiro.aop.MethodInvocation;
import org.apache.shiro.authz.aop.AnnotationsAuthorizingMethodInterceptor;
import org.apache.shiro.authz.aop.AuthorizationAnnotations;
import org.aspectj.lang.JoinPoint;
import org.aspectj.lang.reflect.MethodSignature;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.annotation.Annotation;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.Collection;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Extends the annotations authorizing method interceptor class hierarchy to adapt
 * an aspectj {@link JoinPoint} into a {@link MethodInvocation} and to perform the
 * authorization of method invocations.
 *
 * @since 1.0
 */
public class AspectjAnnotationsAuthorizingMethodInterceptor extends AnnotationsAuthorizingMethodInterceptor {
    /**
     * This class's private log instance.
     */
    private static final Logger LOGGER = LoggerFactory.getLogger(AspectjAnnotationsAuthorizingMethodInterceptor.class);

    private final Collection<Class<? extends Annotation>> annotationTypes;

    // Remembers per class whether a method has one of the annotations, so each hierarchy is searched only once.
    private final ClassValue<Map<Method, Boolean>> requiresAuthorization = new ClassValue<>() {
        @Override
        protected Map<Method, Boolean> computeValue(Class<?> type) {
            return new ConcurrentHashMap<>();
        }
    };

    /**
     * Constructs an AspectJ method interceptor for the default Shiro authorization annotations.
     */
    public AspectjAnnotationsAuthorizingMethodInterceptor() {
        this(AuthorizationAnnotations.shiroTypes());
    }

    AspectjAnnotationsAuthorizingMethodInterceptor(Collection<Class<? extends Annotation>> annotationTypes) {
        super(null, annotationTypes);
        this.annotationTypes = annotationTypes;
    }

    /**
     * Tells whether any of this interceptor's annotations applies to the join point,
     * directly or through the hierarchy of the target class.
     */
    boolean requiresAuthorization(JoinPoint joinPoint) {
        Method method = ((MethodSignature) joinPoint.getSignature()).getMethod();
        Object target = joinPoint.getTarget();
        Class<?> type = target != null ? target.getClass() : method.getDeclaringClass();
        return requiresAuthorization.get(type).computeIfAbsent(method, invoked -> annotationTypes.stream()
                .anyMatch(annotation -> AnnotationHierarchy.findAnnotation(invoked, type, annotation) != null));
    }

    /**
     * Performs the method interception of the before advice at the specified joint point.
     *
     * @param aJoinPoint The joint point to intercept.
     * @throws Throwable If an error occurs performing the method invocation.
     */
    protected void performBeforeInterception(JoinPoint aJoinPoint) throws Throwable {
        if (LOGGER.isTraceEnabled()) {
            LOGGER.trace("#### Invoking a method decorated with a Shiro annotation"
                    + "\n\tkind       : " + aJoinPoint.getKind()
                    + "\n\tjoinPoint  : " + aJoinPoint
                    + "\n\tannotations: "
                        + Arrays.toString(((MethodSignature) aJoinPoint.getSignature()).getMethod().getAnnotations())
                    + "\n\ttarget     : " + describe(aJoinPoint.getTarget())
            );
        }

        // 1. Adapt the join point into a method invocation
        BeforeAdviceMethodInvocationAdapter mi = BeforeAdviceMethodInvocationAdapter.createFrom(aJoinPoint);

        // 2. Delegate the authorization of the method call to the super class
        super.invoke(mi);
    }

    // Calling the target's toString() here could run a secured method and re-enter the aspect.
    private static String describe(Object target) {
        return target == null ? "none (static method)"
                : target.getClass().getName() + "@" + Integer.toHexString(System.identityHashCode(target));
    }
}
