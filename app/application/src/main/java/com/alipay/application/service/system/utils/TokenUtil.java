/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.alipay.application.service.system.utils;

import com.alipay.application.service.system.domain.User;
import com.alipay.application.service.system.domain.enums.RoleNameType;
import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTVerifier;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;

import java.util.Date;

public class TokenUtil {

    private static final long EXPIRE_TIME = 24L * 60 * 60 * 1000 * 31 * 12;

    private static final String PORTAL_AUDIENCE = "cloudrec-portal";

    public static String signPortalSession(User user) {
        Date expiresAt = new Date(System.currentTimeMillis() + EXPIRE_TIME);
        return JWT.create().withIssuer("auth0").withAudience(PORTAL_AUDIENCE)
                .withSubject(user.getId().toString()).withClaim("userId", user.getUserId())
                .withClaim("username", user.getUsername()).withClaim("roleName", user.getRoleName().name())
                .withClaim("sessionVersion", user.getSessionVersion())
                .withExpiresAt(expiresAt).sign(Algorithm.HMAC256(SecretKeyUtil.JWT_SECRET_KEY_ENCRYPT_VALUE));
    }

    static User parsePortalSession(String token) {
        try {
            JWTVerifier verifier = JWT.require(Algorithm.HMAC256(SecretKeyUtil.JWT_SECRET_KEY_ENCRYPT_VALUE))
                    .withIssuer("auth0").withAudience(PORTAL_AUDIENCE).build();
            DecodedJWT jwt = verifier.verify(token);

            User user = new User();
            user.setId(Long.valueOf(jwt.getSubject()));
            user.setUserId(jwt.getClaim("userId").asString());
            user.setSessionVersion(jwt.getClaim("sessionVersion").asLong());
            if (user.getSessionVersion() == null) {
                return null;
            }

            String roleName = jwt.getClaim("roleName").asString();
            RoleNameType role = RoleNameType.getRole(roleName);
            user.setRoleName(role);
            return user;
        } catch (Exception e) {
            return null;
        }
    }
}