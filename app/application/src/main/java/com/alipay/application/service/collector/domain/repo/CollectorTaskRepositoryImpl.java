package com.alipay.application.service.collector.domain.repo;


import com.alipay.application.service.collector.domain.TaskResp;
import com.alipay.application.service.collector.enums.TaskStatus;
import com.alipay.application.service.common.utils.DBDistributedLockUtil;
import com.alipay.common.exception.BizException;
import com.alipay.dao.context.UserInfoContext;
import com.alipay.dao.mapper.CloudAccountMapper;
import com.alipay.dao.mapper.CollectorTaskMapper;
import com.alipay.dao.po.CloudAccountPO;
import com.alipay.dao.po.CollectorTaskPO;
import jakarta.annotation.Resource;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.collections4.CollectionUtils;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/*
 *@title CollectorTaskRepositoryImpl
 *@description
 *@author suitianshuang
 *@version 1.0
 *@create 2025/6/16 14:14
 */
@Slf4j
@Repository
public class CollectorTaskRepositoryImpl implements CollectorTaskRepository {

    @Resource
    private CollectorTaskMapper collectorTaskMapper;
    @Resource
    private CloudAccountMapper cloudAccountMapper;
    @Resource
    private DBDistributedLockUtil dbDistributedLockUtil;

    private static final String localLockPrefix = "collector_task_";

    @Override
    public void initTask(String cloudAccountId, String taskType) {
        // 1 min distributed lock to prevent multiple clicks during a period of time
        String lockKey = localLockPrefix + cloudAccountId + "_" + taskType;
        if (!dbDistributedLockUtil.tryLock(lockKey, 1000 * 60)) {
            throw new BizException("The task is being created, please wait");
        }

        try {
            CollectorTaskPO collectorTaskPO = new CollectorTaskPO();
            collectorTaskPO.setCloudAccountId(cloudAccountId);
            CloudAccountPO cloudAccountPO = cloudAccountMapper.findByCloudAccountId(cloudAccountId);
            if (cloudAccountPO == null) {
                throw new BizException("The cloud account does not exist");
            }

            List<CollectorTaskPO> taskList = collectorTaskMapper.findListByCloudAccount(cloudAccountId, taskType, TaskStatus.getNotEndedStatusList());
            if (CollectionUtils.isNotEmpty(taskList)) {
                throw new BizException("The task already exists");
            }

            collectorTaskPO.setPlatform(cloudAccountPO.getPlatform());
            collectorTaskPO.setType(taskType);
            collectorTaskPO.setUserId(UserInfoContext.getCurrentUser().getUserId());
            collectorTaskPO.setStatus(TaskStatus.waiting.name());
            collectorTaskMapper.insertSelective(collectorTaskPO);
        }catch (Exception e){
            log.error("Duplicate task detected for cloudAccountId: {}, taskType: {}", cloudAccountId, taskType, e);
            throw new BizException(e.getMessage());
        } finally {
            try {
                dbDistributedLockUtil.releaseLock(lockKey);
            } catch (Exception e) {
                log.error("Failed to release distributed lock for key: {}", lockKey, e);
            }
        }
    }


    @Override
    @Transactional
    public List<TaskResp> lockTask(String regValue, String platform, List<String> sites) {
        Map<String, List<TaskResp.TaskParam>> claimed = new LinkedHashMap<>();
        for (CollectorTaskPO task : collectorTaskMapper.findClaimable(platform, sites, 50)) {
            if (collectorTaskMapper.claim(task, regValue) != 1) {
                continue; // Another worker changed the lease since this candidate was selected.
            }
            TaskResp.TaskParam param = new TaskResp.TaskParam();
            param.setTaskId(task.getId());
            param.setCloudAccountId(task.getCloudAccountId());
            claimed.computeIfAbsent(task.getType(), key -> new ArrayList<>()).add(param);
        }
        List<TaskResp> result = new ArrayList<>();
        claimed.forEach((type, params) -> {
            TaskResp response = new TaskResp();
            response.setTaskType(type);
            response.setTaskParams(params);
            result.add(response);
        });
        return result;
    }
}
