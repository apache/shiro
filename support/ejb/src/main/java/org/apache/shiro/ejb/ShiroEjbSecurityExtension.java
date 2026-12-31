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
package org.apache.shiro.ejb;

import jakarta.ejb.Singleton;
import jakarta.ejb.Stateful;
import jakarta.ejb.Stateless;
import jakarta.enterprise.inject.build.compatible.spi.BuildCompatibleExtension;
import jakarta.enterprise.inject.build.compatible.spi.ClassConfig;
import jakarta.enterprise.inject.build.compatible.spi.Enhancement;

import org.apache.shiro.cdi.ShiroSecurityExtension;

/**
 * Secures EJBs whose superclass or interface carries an authorization annotation.
 * <p>
 * EJBs that are annotated themselves are already handled by {@link ShiroSecurityExtension}.
 * Session beans are not scoped or stereotyped, so the inherited-security enhancement
 * of that extension never sees them. This extension applies the same rule to them.
 * Message-driven beans are excluded on purpose: no Subject is bound on the container's listener thread.
 */
public class ShiroEjbSecurityExtension implements BuildCompatibleExtension {
    @Enhancement(types = Object.class, withSubtypes = true, withAnnotations = {
            Stateless.class, Stateful.class, Singleton.class})
    public void addInheritedSecurity(ClassConfig classConfig) {
        ShiroSecurityExtension.applyInheritedSecurity(classConfig);
    }
}
