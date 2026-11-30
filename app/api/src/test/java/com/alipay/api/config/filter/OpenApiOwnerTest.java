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

import com.alipay.api.config.filter.annotation.aop.OpenApiAspect;
import com.alipay.api.web.openapi.OpenApiController;
import com.alipay.application.service.system.domain.User;
import com.alipay.application.service.system.domain.enums.RoleNameType;
import com.alipay.application.service.system.domain.enums.Status;
import com.alipay.application.service.system.domain.repo.UserRepository;
import com.alipay.application.service.system.utils.DigestSignUtils;
import com.alipay.application.share.request.admin.SaveTenantRequest;
import com.alipay.application.share.vo.ApiResponse;
import com.alipay.common.exception.OpenAipNoAuthException;
import com.alipay.dao.context.UserInfoContext;
import com.alipay.dao.mapper.OpenApiAuthMapper;
import com.alipay.dao.po.OpenApiAuthPO;
import org.aspectj.lang.JoinPoint;
import org.aspectj.lang.reflect.MethodSignature;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.validation.BindingResult;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class OpenApiOwnerTest {
    @Mock OpenApiAuthMapper keys;
    @Mock UserRepository users;
    @Mock DigestSignUtils signatures;
    @Mock JoinPoint operation;
    @InjectMocks OpenApiAspect aspect;

    private final MockHttpServletRequest request = new MockHttpServletRequest();
    private final OpenApiAuthPO key = new OpenApiAuthPO();

    @BeforeEach
    void bindRequest() {
        request.addHeader(DigestSignUtils.ACCESS_KEY_NAME, "integration-key");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        key.setOwnerUid(7L);
        key.setUserId("integration-owner");
        key.setSecretKey("integration-secret");
        when(keys.findByAccessKey("integration-key")).thenReturn(key);
    }

    @AfterEach
    void clearRequest() {
        aspect.clearUserInfo();
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    void keyIssuedBeforeOwnerBindingIsRejected() {
        key.setOwnerUid(null);
        assertThrows(OpenAipNoAuthException.class, () -> aspect.processRequest(operation));
        verifyNoInteractions(signatures, users);
    }

    @Test
    void rejectsADeletedDisabledOrRecreatedOwnerEvenWhenTheSignatureIsValid() {
        when(signatures.isAuth(request, key.getSecretKey())).thenReturn(ApiResponse.SUCCESS);
        User owner = new User();
        owner.setStatus(Status.invalid);
        owner.setId(7L);
        when(users.find(key.getUserId())).thenReturn(null, owner, owner);

        assertThrows(OpenAipNoAuthException.class, () -> aspect.processRequest(operation));
        assertThrows(OpenAipNoAuthException.class, () -> aspect.processRequest(operation));

        owner.setStatus(Status.valid);
        owner.setId(8L);
        assertThrows(OpenAipNoAuthException.class, () -> aspect.processRequest(operation));
        assertNull(UserInfoContext.getCurrentUser().getUid());
    }

    @Test
    void privilegedOperationUsesTheCurrentOwnerRole() throws Exception {
        when(signatures.isAuth(request, key.getSecretKey())).thenReturn(ApiResponse.SUCCESS);
        User owner = new User();
        owner.setId(key.getOwnerUid());
        owner.setStatus(Status.valid);
        owner.setRoleName(RoleNameType.user);
        when(users.find(key.getUserId())).thenReturn(owner);
        MethodSignature method = mock(MethodSignature.class);
        when(operation.getSignature()).thenReturn(method);
        when(method.getMethod()).thenReturn(OpenApiController.class.getMethod(
                "saveTenant", SaveTenantRequest.class, BindingResult.class));

        assertThrows(OpenAipNoAuthException.class, () -> aspect.processRequest(operation));
        owner.setRoleName(RoleNameType.admin);
        aspect.processRequest(operation);
        assertEquals(owner.getId(), UserInfoContext.getCurrentUser().getUid());
    }
}
