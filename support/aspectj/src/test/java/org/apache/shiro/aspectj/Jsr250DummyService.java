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

/**
 * Dummy service annotated with JSR-250 security annotations for AspectJ weaving tests.
 */
public class Jsr250DummyService {

    @RolesAllowed("admin")
    public void adminOnly() {
    }

    @RolesAllowed({"admin", "user"})
    public void adminOrUser() {
    }

    @PermitAll
    public void permitAll() {
    }

    @DenyAll
    public void denyAll() {
    }

    @RolesAllowed("admin")
    public static class ClassRestrictedJsr250Service {

        public void invoke() {
        }
    }
}
