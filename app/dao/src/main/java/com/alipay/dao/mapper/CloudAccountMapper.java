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
package com.alipay.dao.mapper;

import com.alipay.dao.dto.CloudAccountDTO;
import com.alipay.dao.po.CloudAccountPO;
import org.apache.ibatis.annotations.Param;

import java.util.List;

public interface CloudAccountMapper {
    int deleteByPrimaryKey(Long id);

    int insertSelective(CloudAccountPO record);

    CloudAccountPO selectByPrimaryKey(Long id);

    int updateByPrimaryKeySelective(CloudAccountPO record);

    List<CloudAccountPO> findList(CloudAccountDTO cloudAccountDTO);

    List<CloudAccountPO> findAll();

    List<CloudAccountPO> findNotRunningAccount(@Param("platform") String platform, @Param("sites") List<String> sites);

    CloudAccountPO lockEligibleTaskAccount(@Param("account") String account, @Param("platform") String platform,
                                          @Param("sites") List<String> sites);

    int setCollectionState(@Param("id") Long id, @Param("state") String state,
                           @Param("scanTime") java.util.Date scanTime);

    int resetExpiredCollections();

    int releaseOwnedCollection(@Param("account") String account, @Param("platform") String platform,
                               @Param("recordId") Long recordId, @Param("device") String device);

    CloudAccountPO findByCloudAccountId(String cloudAccountId);

    CloudAccountPO findOne(@Param("cloudAccountId") String cloudAccountId, @Param("platform") String platform);

    int findCount(CloudAccountDTO cloudAccountDTO);

}