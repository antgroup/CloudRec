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
package com.alipay.application.service.resource;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.serializer.SerializerFeature;
import com.alipay.application.service.collector.SchedulerManager;
import com.alipay.application.share.request.resource.DataPushRequest;
import com.alipay.application.share.request.resource.ResourceInstance;
import com.alipay.common.enums.Status;
import com.alipay.dao.mapper.CloudAccountMapper;
import com.alipay.dao.mapper.CloudResourceInstanceMapper;
import com.alipay.dao.mapper.CollectorRecordMapper;
import com.alipay.dao.mapper.ResourceDetailConfigMapper;
import com.alipay.dao.po.CloudAccountPO;
import com.alipay.dao.po.CloudResourceInstancePO;
import com.alipay.dao.po.CollectorRecordPO;
import com.alipay.dao.po.ResourceDetailConfigPO;
import com.jayway.jsonpath.Configuration;
import com.jayway.jsonpath.JsonPath;
import jakarta.annotation.Resource;
import lombok.extern.slf4j.Slf4j;
import org.apache.logging.log4j.util.Strings;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.CollectionUtils;

import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

@Slf4j
@Service
public class SaveResourceServiceImpl implements SaveResourceService {

    @Resource
    private CloudAccountMapper cloudAccountMapper;

    @Resource
    private ResourceDetailConfigMapper resourceDetailConfigMapper;

    @Resource
    private CloudResourceInstanceMapper cloudResourceInstanceMapper;

    @Resource
    private AsyncTaskMonitorService asyncTaskMonitorService;

    @Resource
    private CollectorRecordMapper collectorRecordMapper;

    @Resource
    private TransactionTemplate transactions;

    private static final int MAX_RETRY_ATTEMPTS = 3;
    private static final int RETRY_DELAY_SECONDS = 120;

    public void saveOrUpdateData(DataPushRequest.Data dataPushRequest) {
        saveOrUpdateDataWithRetry(dataPushRequest, 0);
    }

    private void saveOrUpdateDataWithRetry(DataPushRequest.Data dataPushRequest, int retryCount) {
        try {
            transactions.executeWithoutResult(status -> writeCurrentBatch(dataPushRequest));
        } catch (Exception e) {
            log.warn("cloud account id :{} save resource instance error, retry count: {}", dataPushRequest.getCloudAccountId(), retryCount, e);
            if (retryCount < MAX_RETRY_ATTEMPTS) {
                SchedulerManager.getScheduler().schedule(
                        () -> saveOrUpdateDataWithRetry(dataPushRequest, retryCount + 1),
                        RETRY_DELAY_SECONDS,
                        TimeUnit.SECONDS
                );
            } else {
                log.error("cloud account id :{} save resource instance failed after {} retries", dataPushRequest.getCloudAccountId(), MAX_RETRY_ATTEMPTS);
            }
        }
    }

    private void writeCurrentBatch(DataPushRequest.Data dataPushRequest) {
        String accountId = dataPushRequest.getCloudAccountId();
        String platform = dataPushRequest.getPlatform();
        // Dispatch takes the same account lock before creating the next collection record.
        CloudAccountPO cloudAccountPO = cloudAccountMapper.lockEligibleTaskAccount(accountId, platform, null);
        if (cloudAccountPO == null) {
            return;
        }
        CollectorRecordPO latest = collectorRecordMapper.lockLatestForAccount(accountId, platform);
        if (latest == null || !latest.getId().equals(dataPushRequest.getCollectRecordId())
                || !platform.equals(latest.getPlatform())) {
            return;
        }

        for (ResourceInstance resourceInstance : dataPushRequest.getResourceInstancesAll()) {
            CloudResourceInstancePO cloudResourceInstancePO = cloudResourceInstanceMapper.findOne(dataPushRequest.getPlatform(), dataPushRequest.getResourceType(), dataPushRequest.getCloudAccountId(), resourceInstance.getResourceId());
            if (cloudResourceInstancePO == null) {
                cloudResourceInstancePO = new CloudResourceInstancePO();
                cloudResourceInstancePO.setAddress(resourceInstance.getAddress());
                cloudResourceInstancePO.setCloudAccountId(dataPushRequest.getCloudAccountId());
                cloudResourceInstancePO.setAlias(cloudAccountPO.getAlias());
                cloudResourceInstancePO.setResourceType(dataPushRequest.getResourceType());
                cloudResourceInstancePO.setPlatform(dataPushRequest.getPlatform());
                cloudResourceInstancePO.setResourceId(resourceInstance.getResourceId());
                cloudResourceInstancePO.setResourceName(resourceInstance.getResourceName());
                cloudResourceInstancePO.setInstance(JSON.toJSONString(resourceInstance.getInstance(), SerializerFeature.WriteMapNullValue));
                cloudResourceInstancePO.setVersion(dataPushRequest.getVersion());
                cloudResourceInstancePO.setTenantId(cloudAccountPO.getTenantId());
                cloudResourceInstancePO.setCustomFieldValue(parseCustomField(cloudResourceInstancePO));
                cloudResourceInstanceMapper.insertSelective(cloudResourceInstancePO);
            } else {
                cloudResourceInstancePO.setResourceName(resourceInstance.getResourceName());
                cloudResourceInstancePO.setInstance(JSON.toJSONString(resourceInstance.getInstance(), SerializerFeature.WriteMapNullValue));
                cloudResourceInstancePO.setAddress(resourceInstance.getAddress());
                cloudResourceInstancePO.setVersion(dataPushRequest.getVersion());
                cloudResourceInstancePO.setTenantId(cloudAccountPO.getTenantId());
                cloudResourceInstancePO.setGmtModified(new Date());
                cloudResourceInstancePO.setCustomFieldValue(parseCustomField(cloudResourceInstancePO));
                // Clean up pre-delete tags
                cloudResourceInstancePO.setDeletedAt(null);
                cloudResourceInstancePO.setDelNum(0);
                cloudResourceInstanceMapper.updateByPrimaryKeySelective(cloudResourceInstancePO);
            }
        }
    }

    @Override
    public void acceptResourceData(DataPushRequest.Data parseObject) {

        try {
            // Process data asynchronously to improve response time
            saveOrUpdateDataAsync(parseObject);
        } catch (Exception e) {
            log.error("acceptResourceData error", e);
            return;
        }

        log.info("Resource data accepted for async processing, cloudAccountId: {}, resourceType: {}, platform: {}",
                parseObject.getCloudAccountId(), parseObject.getResourceType(), parseObject.getPlatform());
    }

    /**
     * Asynchronously process resource data to improve API response time
     * Uses dedicated thread pool for resource data processing with monitoring
     *
     * @param dataPushRequest the data to be processed
     * @return CompletableFuture for async operation tracking
     */
    @Async("resourceDataTaskExecutor")
    public CompletableFuture<Void> saveOrUpdateDataAsync(DataPushRequest.Data dataPushRequest) {
        String taskId = generateTaskId(dataPushRequest);

        // Record task submission for monitoring
        asyncTaskMonitorService.recordTaskSubmission(taskId,
                dataPushRequest.getCloudAccountId(),
                dataPushRequest.getResourceType(),
                dataPushRequest.getPlatform());

        try {
            log.info("Starting async processing [{}] for cloudAccountId: {}, resourceType: {}, platform: {}",
                    taskId, dataPushRequest.getCloudAccountId(), dataPushRequest.getResourceType(), dataPushRequest.getPlatform());

            this.saveOrUpdateData(dataPushRequest);

            // Record successful completion
            asyncTaskMonitorService.recordTaskCompletion(taskId);

            log.info("Completed async processing [{}] for cloudAccountId: {}, resourceType: {}, platform: {}",
                    taskId, dataPushRequest.getCloudAccountId(), dataPushRequest.getResourceType(), dataPushRequest.getPlatform());

            return CompletableFuture.completedFuture(null);
        } catch (Exception e) {
            // Record task failure
            asyncTaskMonitorService.recordTaskFailure(taskId, e);

            log.error("Async processing failed [{}] for cloudAccountId: {}, resourceType: {}, platform: {}",
                    taskId, dataPushRequest.getCloudAccountId(), dataPushRequest.getResourceType(), dataPushRequest.getPlatform(), e);

            // Return completed future even on error to prevent blocking
            return CompletableFuture.completedFuture(null);
        }
    }

    /**
     * Generate unique task ID for monitoring purposes
     *
     * @param dataPushRequest the data request
     * @return unique task identifier
     */
    private String generateTaskId(DataPushRequest.Data dataPushRequest) {
        return String.format("%s-%s-%s-%d",
                dataPushRequest.getCloudAccountId(),
                dataPushRequest.getResourceType(),
                dataPushRequest.getPlatform(),
                System.currentTimeMillis());
    }

    @Override
    public void refreshResourceUpdateTime(String cloudAccountId) {
        while (true) {
            int effectCount = cloudResourceInstanceMapper.refreshUpdateTime(new Date(), cloudAccountId);
            if (effectCount == 0) {
                break;
            }
        }

        log.info("refresh resource update time success, cloudAccountId:{}", cloudAccountId);
    }

    public String parseCustomField(CloudResourceInstancePO resourceInstance) {
        // Query all configurations
        List<ResourceDetailConfigPO> list = resourceDetailConfigMapper.findList(resourceInstance.getPlatform(),
                resourceInstance.getResourceType(), null, Status.valid.name());
        if (CollectionUtils.isEmpty(list)) {
            return null;
        }

        // Parse asset data
        Object document = Configuration.defaultConfiguration().jsonProvider().parse(resourceInstance.getInstance());
        List<String> fieldValueList = getPath(document, list);
        if (CollectionUtils.isEmpty(fieldValueList)) {
            return null;
        }

        return Strings.join(fieldValueList, ',');
    }

    private List<String> getPath(Object document, List<ResourceDetailConfigPO> list) {
        List<String> result = new ArrayList<>();
        for (ResourceDetailConfigPO po : list) {
            try {
                result.add(JSON.toJSONString(JsonPath.read(document, po.getPath())));
            } catch (Exception e) {
                log.warn("jsonpath error:{}", po.getPath(), e);
            }
        }

        return result;
    }
}
