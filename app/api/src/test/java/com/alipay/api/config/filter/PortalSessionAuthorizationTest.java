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
package com.alipay.api.config.filter;

import com.alipay.api.config.filter.annotation.aop.AdminPermissionLimit;
import com.alipay.api.config.filter.annotation.aop.AdminPermissionLimitAspect;
import com.alipay.api.config.handler.GlobalExceptionHandler;
import com.alipay.application.service.system.domain.User;
import com.alipay.application.service.system.domain.enums.RoleNameType;
import com.alipay.application.service.system.domain.enums.Status;
import com.alipay.application.service.system.domain.repo.UserRepository;
import com.alipay.application.service.system.utils.PortalSessionService;
import com.alipay.application.service.system.utils.SecretKeyUtil;
import com.alipay.application.service.system.utils.TokenUtil;
import com.alipay.application.share.vo.ApiResponse;
import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.aop.aspectj.annotation.AspectJProxyFactory;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Date;
import java.util.UUID;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;

class PortalSessionAuthorizationTest {
    private final UserRepository users = mock(UserRepository.class);
    private final User account = new User();
    private String originalSecret;
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        originalSecret = SecretKeyUtil.JWT_SECRET_KEY_ENCRYPT_VALUE;
        SecretKeyUtil.JWT_SECRET_KEY_ENCRYPT_VALUE = UUID.randomUUID().toString();
        account.setId(42L);
        account.setSessionVersion(0L);
        account.setUserId("account");
        account.setStatus(Status.valid);
        account.setRoleName(RoleNameType.admin);
        when(users.find(account.getUserId())).thenReturn(account);

        PortalSessionService sessions = new PortalSessionService(users);
        AspectJProxyFactory proxy = new AspectJProxyFactory(new Controller());
        proxy.addAspect(new AdminPermissionLimitAspect(sessions));
        Controller controller = proxy.getProxy();
        mvc = MockMvcBuilders.standaloneSetup(controller)
                .addInterceptors(new PermissionInterceptor(sessions))
                .setControllerAdvice(new GlobalExceptionHandler()).build();
    }

    @AfterEach
    void restoreSecret() {
        SecretKeyUtil.JWT_SECRET_KEY_ENCRYPT_VALUE = originalSecret;
    }

    @Test
    void demotedAdminLosesAdminAccessAndCanSignInAsAMember() throws Exception {
        String adminSession = TokenUtil.signPortalSession(account);
        expectCode("/admin", adminSession, ApiResponse.SUCCESS_CODE);

        account.setRoleName(RoleNameType.user);
        account.setSessionVersion(1L);
        expectCode("/admin", adminSession, ApiResponse.ACCESS_DENIED);
        String memberSession = TokenUtil.signPortalSession(account);
        expectCode("/account", memberSession, ApiResponse.SUCCESS_CODE);
        expectCode("/admin", memberSession, ApiResponse.ACCESS_DENIED);
        account.setRoleName(RoleNameType.admin);
        account.setSessionVersion(2L);
        expectCode("/admin", adminSession, ApiResponse.ACCESS_DENIED);
        expectCode("/admin", TokenUtil.signPortalSession(account), ApiResponse.SUCCESS_CODE);
    }

    @Test
    void deletedOrRecreatedAccountCannotResumeTheOldSession() throws Exception {
        String previousSession = TokenUtil.signPortalSession(account);
        when(users.find("account")).thenReturn(null);
        expectCode("/account", previousSession, ApiResponse.ACCESS_DENIED);

        account.setId(43L);
        when(users.find("account")).thenReturn(account);
        expectCode("/admin", previousSession, ApiResponse.ACCESS_DENIED);
        expectCode("/admin", TokenUtil.signPortalSession(account), ApiResponse.SUCCESS_CODE);
    }

    @Test
    void disabledAccountCannotUseProtectedRoutes() throws Exception {
        String session = TokenUtil.signPortalSession(account);
        account.setStatus(Status.invalid);
        account.setSessionVersion(1L);
        expectCode("/account", session, ApiResponse.ACCESS_DENIED);
        expectCode("/admin", session, ApiResponse.ACCESS_DENIED);
        account.setStatus(Status.valid);
        account.setSessionVersion(2L);
        expectCode("/account", session, ApiResponse.ACCESS_DENIED);
    }

    @Test
    void legacySessionsAndCollectorRegistrationTokensCannotBeUsedAsPortalSessions() throws Exception {
        Date expiry = new Date(System.currentTimeMillis() + 60000);
        String legacySession = JWT.create().withIssuer("auth0").withClaim("userId", "account")
                .withClaim("roleName", "admin").withExpiresAt(expiry)
                .sign(Algorithm.HMAC256(SecretKeyUtil.JWT_SECRET_KEY_ENCRYPT_VALUE));
        expectCode("/account", legacySession, ApiResponse.ACCESS_DENIED);
        String legacyCollector = JWT.create().withIssuer("auth0").withClaim("userId", "account")
                .withExpiresAt(expiry).sign(Algorithm.HMAC256(SecretKeyUtil.JWT_SECRET_KEY_ENCRYPT_VALUE));
        expectCode("/account", legacyCollector, ApiResponse.ACCESS_DENIED);
        expectCode("/account", UUID.randomUUID().toString(), ApiResponse.ACCESS_DENIED);
    }

    private void expectCode(String path, String token, int code) throws Exception {
        mvc.perform(get(path).header("token", token)).andExpect(jsonPath("$.code").value(code));
    }

    @RestController
    static class Controller {
        @GetMapping("/account")
        public ApiResponse<String> account() {
            return ApiResponse.SUCCESS;
        }

        @AdminPermissionLimit
        @GetMapping("/admin")
        public ApiResponse<String> admin() {
            return ApiResponse.SUCCESS;
        }
    }
}
