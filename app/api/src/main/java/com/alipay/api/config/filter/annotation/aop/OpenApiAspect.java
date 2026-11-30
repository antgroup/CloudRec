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
package com.alipay.api.config.filter.annotation.aop;

import com.alipay.application.service.system.domain.User;
import com.alipay.application.service.system.domain.enums.RoleNameType;
import com.alipay.application.service.system.domain.enums.Status;
import com.alipay.application.service.system.domain.repo.UserRepository;
import com.alipay.application.service.system.utils.DigestSignUtils;
import com.alipay.application.share.vo.ApiResponse;
import com.alipay.common.exception.OpenAipNoAuthException;
import com.alipay.dao.context.UserInfoContext;
import com.alipay.dao.context.UserInfoDTO;
import com.alipay.dao.mapper.OpenApiAuthMapper;
import com.alipay.dao.po.OpenApiAuthPO;
import jakarta.annotation.Resource;
import jakarta.servlet.http.HttpServletRequest;
import org.apache.commons.lang3.StringUtils;
import org.aspectj.lang.JoinPoint;
import org.aspectj.lang.annotation.After;
import org.aspectj.lang.annotation.Aspect;
import org.aspectj.lang.annotation.Before;
import org.aspectj.lang.annotation.Pointcut;
import org.aspectj.lang.reflect.MethodSignature;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;


@Aspect
@Component
public class OpenApiAspect {

    @Resource
    private DigestSignUtils digestSignUtils;
    
    @Resource
    private OpenApiAuthMapper openApiAuthMapper;
    
    @Resource
    private UserRepository userRepository;

    @Pointcut("@within(com.alipay.api.config.filter.annotation.aop.OpenApi) || " +
            "@annotation(com.alipay.api.config.filter.annotation.aop.OpenApi)")
    public void openApiPointcut() {
    }

    @Before("openApiPointcut()")
    public void processRequest(JoinPoint joinPoint) {
        HttpServletRequest request = ((ServletRequestAttributes) RequestContextHolder.currentRequestAttributes()).getRequest();
        String accessKey = request.getHeader(DigestSignUtils.ACCESS_KEY_NAME);
        if (StringUtils.isBlank(accessKey)) {
            throw new OpenAipNoAuthException("Authentication failed");
        }
        OpenApiAuthPO key = openApiAuthMapper.findByAccessKey(accessKey);
        // Unbound keys from older releases must be replaced by their owners.
        if (key == null || key.getOwnerUid() == null) {
            throw new OpenAipNoAuthException("Authentication failed");
        }
        ApiResponse<String> result = digestSignUtils.isAuth(request, key.getSecretKey());
        if (result.getCode() != ApiResponse.SUCCESS_CODE) {
            throw new OpenAipNoAuthException("Authentication failed");
        }

        User owner = userRepository.find(key.getUserId());
        if (owner == null || owner.getStatus() != Status.valid || !key.getOwnerUid().equals(owner.getId())) {
            throw new OpenAipNoAuthException("Authentication failed");
        }
        MethodSignature signature = (MethodSignature) joinPoint.getSignature();
        OpenApi operation = signature.getMethod().getAnnotation(OpenApi.class);
        OpenApi controller = signature.getMethod().getDeclaringClass().getAnnotation(OpenApi.class);
        boolean requiresAdmin = (operation != null && operation.requiresAdmin())
                || (controller != null && controller.requiresAdmin());
        if (requiresAdmin && owner.getRoleName() != RoleNameType.admin) {
            throw new OpenAipNoAuthException("Administrator permission required");
        }

        UserInfoDTO userInfo = new UserInfoDTO();
        userInfo.setUid(owner.getId());
        userInfo.setUserId(owner.getUserId());
        userInfo.setUsername(owner.getUsername());
        userInfo.setTenantId(owner.getTenantId());
        UserInfoContext.setCurrentUser(userInfo);
    }

    @After("openApiPointcut()")
    public void clearUserInfo() {
        UserInfoContext.clear();
    }
}
