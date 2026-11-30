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
package com.alipay.application.service.system;


import com.alipay.common.exception.BizException;
import com.alipay.dao.context.UserInfoContext;
import com.alipay.dao.mapper.OpenApiAuthMapper;
import com.alipay.dao.po.OpenApiAuthPO;
import jakarta.annotation.Resource;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

/*
 *@title AccessKeyServiceImpl
 *@description
 *@author jietian
 *@version 1.0
 *@create 2025/1/3 17:19
 */
@Service
public class AccessKeyServiceImpl implements AccessKeyService {

    @Resource
    private OpenApiAuthMapper openApiAuthMapper;

    /**
     * The maximum number of aks that users can create
     */
    private static final int MAX_ACCESS_KEY_COUNT = 3;

    private static final SecureRandom RANDOM = new SecureRandom();

    @Override
    @Transactional
    public void createAccessKey() {
        Long ownerUid = UserInfoContext.getCurrentUser().getUid();
        // Serializes the per-owner quota check and key creation.
        String userId = openApiAuthMapper.lockActiveOwner(ownerUid);
        if (userId == null) {
            throw new BizException("Active account required");
        }
        if (openApiAuthMapper.findByOwner(ownerUid).size() >= MAX_ACCESS_KEY_COUNT) {
            throw new BizException("Only 3 AccessKeys can be created at most");
        }

        byte[] secret = new byte[32];
        RANDOM.nextBytes(secret);
        OpenApiAuthPO key = new OpenApiAuthPO();
        key.setOwnerUid(ownerUid);
        key.setUserId(userId);
        key.setAccessKey(UUID.randomUUID().toString());
        key.setSecretKey(HexFormat.of().formatHex(secret));
        openApiAuthMapper.insertSelective(key);
    }

    @Override
    public void deleteAccessKey(Long id) {
        openApiAuthMapper.deleteOwnedKey(id, UserInfoContext.getCurrentUser().getUid());
    }

    @Override
    public void remarkAccessKey(Long id, String remark) {
        if (openApiAuthMapper.remarkOwnedKey(id, UserInfoContext.getCurrentUser().getUid(), remark) == 0) {
            throw new BizException("Access key not found");
        }
    }

    @Override
    public List<OpenApiAuthPO> queryAccessKeyList() {
        return openApiAuthMapper.findByOwner(UserInfoContext.getCurrentUser().getUid());
    }
}
