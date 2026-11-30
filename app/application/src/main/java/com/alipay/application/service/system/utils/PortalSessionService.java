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
import com.alipay.application.service.system.domain.enums.Status;
import com.alipay.application.service.system.domain.repo.UserRepository;
import com.alipay.common.exception.UserNoLoginException;
import jakarta.servlet.http.HttpServletRequest;
import org.apache.commons.lang3.StringUtils;
import org.springframework.stereotype.Service;

@Service
public class PortalSessionService {
    private static final String REQUEST_ATTRIBUTE = PortalSessionService.class.getName() + ".";
    private final UserRepository users;

    public PortalSessionService(UserRepository users) {
        this.users = users;
    }

    public User authenticate(HttpServletRequest request, String header) {
        String attribute = REQUEST_ATTRIBUTE + header;
        if (request.getAttribute(attribute) instanceof User user) {
            return user;
        }
        User user = authenticate(request.getHeader(header));
        request.setAttribute(attribute, user);
        return user;
    }

    public User authenticate(String token) {
        User claims = TokenUtil.parsePortalSession(token);
        if (claims == null || StringUtils.isBlank(claims.getUserId())) {
            throw new UserNoLoginException("Invalid session, please log in again");
        }
        User user = users.find(claims.getUserId());
        if (user == null || !claims.getId().equals(user.getId()) || user.getStatus() != Status.valid
                || !claims.getSessionVersion().equals(user.getSessionVersion())
                || claims.getRoleName() != user.getRoleName()) {
            throw new UserNoLoginException("Account or permissions changed, please log in again");
        }
        return user;
    }
}
