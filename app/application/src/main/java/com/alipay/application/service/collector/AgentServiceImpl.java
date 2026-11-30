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
package com.alipay.application.service.collector;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.serializer.SerializerFeature;
import com.alipay.application.service.collector.domain.Agent;
import com.alipay.application.service.collector.domain.CollectRecordInfo;
import com.alipay.application.service.collector.domain.TaskResp;
import com.alipay.application.service.collector.domain.repo.AgentRepository;
import com.alipay.application.service.collector.domain.repo.CollectorTaskRepository;
import com.alipay.application.service.collector.enums.TaskStatus;
import com.alipay.application.service.common.Platform;
import com.alipay.application.service.common.utils.DBDistributedLockUtil;
import com.alipay.application.service.resource.DelResourceService;
import com.alipay.application.service.resource.SaveResourceService;
import com.alipay.application.service.resource.job.ClearJob;
import com.alipay.application.service.rule.job.AccountScanJob;
import org.apache.commons.codec.digest.DigestUtils;
import com.alipay.application.share.request.collector.AcceptSupportResourceTypeRequest;
import com.alipay.application.share.request.collector.LogRequest;
import com.alipay.application.share.request.resource.DataPushRequest;
import com.alipay.application.share.vo.ApiResponse;
import com.alipay.application.share.vo.ListVO;
import com.alipay.application.share.vo.collector.AgentCloudAccountVO;
import com.alipay.application.share.vo.collector.AgentRegistryVO;
import com.alipay.application.share.vo.collector.OnceTokenVO;
import com.alipay.application.share.vo.collector.Registry;
import com.alipay.common.enums.PlatformType;
import com.alipay.common.enums.Status;
import com.alipay.common.exception.BizException;
import com.alipay.common.utils.DateUtil;
import com.alipay.common.utils.ListUtils;
import com.alipay.dao.dto.AgentRegistryDTO;
import com.alipay.dao.dto.CollectorRecordDTO;
import com.alipay.dao.mapper.*;
import com.alipay.dao.po.*;
import jakarta.annotation.Resource;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.collections4.CollectionUtils;
import org.apache.commons.lang3.StringUtils;
import org.apache.logging.log4j.util.Strings;
import org.jetbrains.annotations.NotNull;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;

/*
 *@title AgentServiceImpl
 *@description
 *@author jietian
 *@version 1.0
 *@create 2024/8/13 14:20
 */

@Slf4j
@Service
public class AgentServiceImpl implements AgentService {

    /**
     * Maximum number of accounts per collector
     */
    private static final Integer MAX_ACCOUNT_COUNT = 50;

    @Resource
    private AgentRegistryMapper agentRegistryMapper;
    @Resource
    private AgentRepository agentRepository;
    @Resource
    private AgentRegistryTokenMapper agentRegistryTokenMapper;
    @Resource
    private UserMapper userMapper;
    @Resource
    private CloudAccountMapper cloudAccountMapper;
    @Resource
    private ResourceMapper resourceMapper;
    @Resource
    private PlatformMapper platformMapper;
    @Resource
    private AgentRegistryCloudAccountMapper agentRegistryCloudAccountMapper;
    @Resource
    private ClearJob clearJob;
    @Resource
    private AccountScanJob accountScanJob;
    @Resource
    private DelResourceService delResourceService;
    @Resource
    private CollectorRecordMapper collectorRecordMapper;
    @Resource
    private CollectorTaskRepository collectorTaskRepository;
    @Resource
    private CollectorTaskMapper collectorTaskMapper;
    @Resource
    private CollectorLogMapper collectorLogMapper;
    @Resource
    private DBDistributedLockUtil dbDistributedLockUtil;
    @Resource
    private SaveResourceService saveResourceService;

    @Value("${collector.bucket.url}")
    private String bucketUrl;

    @Value("${server.url}")
    private String serverUrl;

    private static final String ENROLLMENT_PREFIX = "cr-enroll-";
    private static final String SESSION_PREFIX = "cr-agent-";

    @Transactional
    @Override
    public ApiResponse<Registry.RegistryResponse> registry(Registry registry, String onceToken) {
        if (onceToken == null || !onceToken.startsWith(ENROLLMENT_PREFIX)
                || StringUtils.isAnyBlank(registry.getPlatform(), registry.getSecretKey(), registry.getRegistryValue())) {
            throw new BizException("Invalid collector enrollment");
        }
        byte[] deviceKey = Base64.getDecoder().decode(registry.getSecretKey());
        String deviceId = DigestUtils.sha256Hex(deviceKey);
        if (deviceKey.length != 32 || !deviceId.equals(registry.getRegistryValue())) {
            throw new BizException("Invalid collector identity");
        }
        // Serialize first use across server replicas and platforms of the same installation.
        AgentRegistryTokenPO enrollment = agentRegistryTokenMapper.lockByToken(onceToken);
        if (enrollment == null || !onceToken.equals(enrollment.getOnceToken())) {
            throw new BizException("Unknown collector enrollment");
        }
        Registry.RegistryResponse response = new Registry.RegistryResponse();
        if (Integer.valueOf(2).equals(enrollment.getUsed())) {
            response.setStatus(Status.exit.name());
            return new ApiResponse<>(response);
        }
        if (Integer.valueOf(0).equals(enrollment.getUsed())) {
            if (enrollment.getOnceTokenExpireTime() == null || !enrollment.getOnceTokenExpireTime().after(new Date())) {
                throw new BizException("Collector enrollment expired");
            }
            enrollment.setDeviceId(deviceId);
            enrollment.setUsed(1);
            agentRegistryTokenMapper.updateByPrimaryKeySelective(enrollment);
        } else if (!Integer.valueOf(1).equals(enrollment.getUsed()) || !deviceId.equals(enrollment.getDeviceId())) {
            throw new BizException("Collector enrollment belongs to another device");
        }

        Agent agent = agentRepository.find(registry.getPlatform(), deviceId);
        if (agent == null) {
            agent = Agent.newAgent(registry.getPlatform(), deviceId, registry.getCron(), registry.getAgentName(),
                    registry.getSecretKey(), onceToken, JSON.toJSONString(registry.getHealthStatus()));
        } else {
            if (!onceToken.equals(agent.getOnceToken()) || !registry.getSecretKey().equals(agent.getSecretKey())) {
                throw new BizException("Collector identity mismatch");
            }
            if (Status.exit.name().equals(agent.getStatus())) {
                response.setStatus(Status.exit.name());
                return new ApiResponse<>(response);
            }
            agent.refreshAgent(JSON.toJSONString(registry.getHealthStatus()));
        }
        agentRepository.save(agent);
        response.setPersistentToken(agent.getPersistentToken());
        response.setStatus(agent.getStatus());
        return new ApiResponse<>(response);
    }

    /**
     * Query agent list with memory-based pagination
     * This method retrieves all matching agents and performs pagination in memory
     *
     * @param dto the agent registry query parameters
     * @return ApiResponse containing paginated agent list
     */
    @Override
    public ApiResponse<ListVO<AgentRegistryVO>> queryAgentList(AgentRegistryDTO dto) {
        ListVO<AgentRegistryVO> listVO = new ListVO<>();

        // Get all matching agents without database pagination
        AgentRegistryDTO queryDto = new AgentRegistryDTO();
        queryDto.setPlatform(dto.getPlatform());
        queryDto.setAgentName(dto.getAgentName());
        queryDto.setRegistryValue(dto.getRegistryValue());
        queryDto.setStatus(dto.getStatus());

        List<AgentRegistryPO> allAgents = agentRegistryMapper.findAggList(queryDto);

        if (allAgents.isEmpty()) {
            return new ApiResponse<>(listVO);
        }

        // Memory-based pagination using utility method
        ListUtils.PaginationResult<AgentRegistryPO> paginationResult = ListUtils.paginate(allAgents, dto.getPage(), dto.getSize());
        List<AgentRegistryPO> pagedAgents = paginationResult.getData();
        List<AgentRegistryVO> collect = pagedAgents.stream().map(AgentRegistryVO::build).toList();

        listVO.setData(collect);
        listVO.setTotal(paginationResult.getTotal());

        return new ApiResponse<>(listVO);
    }

    @Override
    public OnceTokenVO getOnceToken(String userId) {
        UserPO userPO = userMapper.findOne(userId);
        if (userPO == null) {
            throw new BizException("User does not exist");
        }

        // Each issued credential enrolls exactly one installation, including its platform workers.
        long expireTime = 60 * 60 * 1000 * 24;
        AgentRegistryTokenPO agentRegistryTokenPO = new AgentRegistryTokenPO();
        agentRegistryTokenPO.setUserId(userId);
        agentRegistryTokenPO.setUsed(0);
        String sign = ENROLLMENT_PREFIX + UUID.randomUUID();
        agentRegistryTokenPO.setOnceToken(sign);
        agentRegistryTokenPO.setOnceTokenCreateTime(new Date());
        agentRegistryTokenPO.setOnceTokenExpireTime(new Date(System.currentTimeMillis() + expireTime));
        agentRegistryTokenMapper.insertSelective(agentRegistryTokenPO);

        return getOnceTokenResult(userPO, agentRegistryTokenPO);
    }

    @Override
    public AgentRegistryPO checkPersistentToken(String platform, String registryValue, String token) {
        AgentRegistryPO agent = requireCollector(token);
        if (!agent.getPlatform().equals(platform) || !agent.getRegistryValue().equals(registryValue)) {
            throw new BizException("Collector identity mismatch");
        }
        return agent;
    }

    private AgentRegistryPO requireCollector(String token) {
        if (token == null || !token.startsWith(SESSION_PREFIX)) {
            throw new BizException("Invalid collector credential");
        }
        AgentRegistryPO agent = agentRegistryMapper.findByPersistentToken(token);
        if (agent == null || !token.equals(agent.getPersistentToken()) || !Status.valid.name().equals(agent.getStatus())) {
            throw new BizException("Invalid collector credential");
        }
        return agent;
    }

    private CloudAccountPO requireEnabledAccount(AgentRegistryPO agent, String accountId) {
        CloudAccountPO account = cloudAccountMapper.lockEligibleTaskAccount(accountId, agent.getPlatform(), null);
        if (account == null) {
            throw new BizException("Collection account is no longer active");
        }
        return account;
    }

    private CollectorRecordPO requireAssignment(AgentRegistryPO agent, String accountId, Long recordId, CollectorRecordPO record) {
        if (record == null || !record.getId().equals(recordId) || record.getEndTime() != null
                || !agent.getPlatform().equals(record.getPlatform()) || !agent.getRegistryValue().equals(record.getRegistryValue())
                || !record.getCloudAccountId().equals(accountId)) {
            throw new BizException("No active collection assigned to this collector");
        }
        return record;
    }

    @Override
    public void acceptResourceData(String token, DataPushRequest request) throws InterruptedException {
        AgentRegistryPO agent = requireCollector(token);
        DataPushRequest.Data data = JSON.parseObject(request.getData(), DataPushRequest.Data.class);
        if (data == null || !agent.getPlatform().equals(data.getPlatform())) {
            throw new BizException("Collector platform mismatch");
        }
        requireAssignment(agent, data.getCloudAccountId(), data.getCollectRecordId(), collectorRecordMapper.findLastOne(data.getCloudAccountId(), agent.getPlatform()));
        saveResourceService.acceptResourceData(data);
    }

    @NotNull
    private OnceTokenVO getOnceTokenResult(UserPO userPO, AgentRegistryTokenPO existPO) {
        List<OnceTokenVO> result = new ArrayList<>();

        // alibaba account
        String scriptTemplate = "curl -L -o %s.tar.gz %s/%s.tar.gz && tar -xzf %s.tar.gz && cd %s && nohup ./%s --serverUrl \"%s\" --accessToken \"%s\" > /dev/null 2>&1 &";
        String alicloudScript = parseScript(scriptTemplate, "deploy_alicloud", "cloudrec_collector_alicloud", bucketUrl, serverUrl, existPO.getOnceToken());
        result.add(createOnceToken(Platform.getPlatformName(PlatformType.ALI_CLOUD.getPlatform()), alicloudScript, userPO, existPO));

        // tencent account
        String tencentScript = parseScript(scriptTemplate, "deploy_tencent", "cloudrec_collector_tencent", bucketUrl, serverUrl, existPO.getOnceToken());
        result.add(createOnceToken(Platform.getPlatformName(PlatformType.TENCENT_CLOUD.getPlatform()), tencentScript, userPO, existPO));

        // huawei account
        String huaweiScript = parseScript(scriptTemplate, "deploy_hws", "cloudrec_collector_hws", bucketUrl, serverUrl, existPO.getOnceToken());
        result.add(createOnceToken(Platform.getPlatformName(PlatformType.HUAWEI_CLOUD.getPlatform()), huaweiScript, userPO, existPO));

        // aws
        String awsScript = parseScript(scriptTemplate, "deploy_aws", "cloudrec_collector_aws", bucketUrl, serverUrl, existPO.getOnceToken());
        result.add(createOnceToken(Platform.getPlatformName(PlatformType.AWS.getPlatform()), awsScript, userPO, existPO));

        // gcp
        String gcpScript = parseScript(scriptTemplate, "deploy_gcp", "cloudrec_collector_gcp", bucketUrl, serverUrl, existPO.getOnceToken());
        result.add(createOnceToken(Platform.getPlatformName(PlatformType.GCP.getPlatform()), gcpScript, userPO, existPO));

        // baidu account
        String baiduScript = parseScript(scriptTemplate, "deploy_baidu", "cloudrec_collector_baidu", bucketUrl, serverUrl, existPO.getOnceToken());
        result.add(createOnceToken(Platform.getPlatformName(PlatformType.BAIDU_CLOUD.getPlatform()), baiduScript, userPO, existPO));

        // huawei private account
        String hwsPrivateScript = parseScript(scriptTemplate, "deploy_hws_private", "cloudrec_collector_hws_private", bucketUrl, serverUrl, existPO.getOnceToken());
        result.add(createOnceToken(Platform.getPlatformName(PlatformType.HUAWEI_CLOUD_PRIVATE.getPlatform()), hwsPrivateScript, userPO, existPO));

        // ali private account
        String alibabCloudPrivateScript = parseScript(scriptTemplate, "deploy_alicloud_private", "cloudrec_collector_alicloud_private", bucketUrl, serverUrl, existPO.getOnceToken());
        result.add(createOnceToken(Platform.getPlatformName(PlatformType.ALI_CLOUD_PRIVATE.getPlatform()), alibabCloudPrivateScript, userPO, existPO));

        // all account platforms
        String cloudRecScript = parseScript(scriptTemplate, "deploy_cloudrec", "cloudrec_collector", bucketUrl, serverUrl, existPO.getOnceToken());
        List<String> platformList = Platform.getPlatformNameList(PlatformType.ALI_CLOUD, PlatformType.TENCENT_CLOUD,
                PlatformType.BAIDU_CLOUD, PlatformType.HUAWEI_CLOUD, PlatformType.TENCENT_CLOUD, PlatformType.BAIDU_CLOUD);
        result.add(createOnceToken(Strings.join(platformList, ','), cloudRecScript, userPO, existPO));

        OnceTokenVO onceToken = createOnceToken(Strings.join(platformList, ','), cloudRecScript, userPO, existPO);
        onceToken.setTokenList(result);
        return onceToken;
    }

    private String parseScript(String scriptTemplate, String zipName, String programName, String bucketUrl, String serverUrl, String accessToken) {
        return String.format(scriptTemplate, zipName, bucketUrl, zipName, zipName, zipName, programName, serverUrl, accessToken);
    }


    private OnceTokenVO createOnceToken(String platformName, String script, UserPO userPO, AgentRegistryTokenPO existPO) {
        OnceTokenVO onceTokenVO = new OnceTokenVO();
        onceTokenVO.setPlatformName(platformName);
        onceTokenVO.setToken(existPO.getOnceToken());
        onceTokenVO.setExpireTime(DateUtil.dateToString(existPO.getOnceTokenExpireTime(), "yyyy-MM-dd HH:mm:ss"));
        onceTokenVO.setScript(script);
        onceTokenVO.setUsername(userPO.getUsername());
        return onceTokenVO;
    }

    @Transactional(rollbackFor = RuntimeException.class)
    @Override
    public ApiResponse<List<AgentCloudAccountVO>> queryCloudAccountList(String persistentToken, String registryValue,
                                                                        String platform, List<String> sites, List<Long> taskIds, Integer freeCloudAccountCount) {

        AgentRegistryPO agentRegistryPO = checkPersistentToken(platform, registryValue, persistentToken);
        String lockKey = "query::cloud::account:list";
        if (!dbDistributedLockUtil.tryLock(lockKey, 5 * 60)) {
            throw new BizException("Failed to acquire the lock");
        }

        try {
            if (agentRegistryPO.getSecretKey() == null) {
                throw new RuntimeException(platform + ":" + registryValue + "SecretKey not exist");
            }

            // 2. check collector count
            AgentRegistryDTO agentRegistryDTO = new AgentRegistryDTO();
            agentRegistryDTO.setStatus(Status.valid.name());
            agentRegistryDTO.setPlatform(platform);
            List<AgentRegistryPO> collectorList = agentRegistryMapper.findList(agentRegistryDTO);
            if (collectorList.isEmpty()) {
                try {
                    Thread.sleep(10 * 1000);
                } catch (InterruptedException e) {
                    throw new RuntimeException(e);
                }
                collectorList = agentRegistryMapper.findList(agentRegistryDTO);
                if (collectorList.isEmpty()) {
                    throw new RuntimeException(platform + ":" + registryValue + "Abnormal heartbeat");
                }
            }

            // 3. get task account
            List<CloudAccountPO> list = new ArrayList<>();
            if (CollectionUtils.isNotEmpty(taskIds)) {
                List<CollectorTaskPO> collectorTaskPOList = collectorTaskMapper.findByIds(taskIds);
                // Obtain it preferentially from the collection task table
                if (collectorTaskPOList.isEmpty() || collectorTaskPOList.size() != new HashSet<>(taskIds).size()
                        || collectorTaskPOList.stream().anyMatch(task -> !registryValue.equals(task.getRegistryValue())
                        || !platform.equals(task.getPlatform()) || !TaskStatus.locked.name().equals(task.getStatus()))) {
                    throw new BizException("Collector task scope mismatch");
                }
                for (CollectorTaskPO task : collectorTaskPOList) {
                    CloudAccountPO account = cloudAccountMapper.lockEligibleTaskAccount(task.getCloudAccountId(), platform, sites);
                    if (account == null || !platform.equals(account.getPlatform())
                            || !Status.valid.name().equals(account.getAccountStatus()) || StringUtils.isBlank(account.getCredentialsJson())) {
                        continue;
                    }
                    if (collectorTaskMapper.startOwnedTask(task.getId(), platform, registryValue) == 1) {
                        list.add(account);
                    }
                }

            } else {
                // Get the number of accounts to be executed based on the currently surviving collector
                list = cloudAccountMapper.findNotRunningAccount(platform, sites);
                if (list.isEmpty()) {
                    throw new RuntimeException(platform + ":" + registryValue
                            + "The account accounts of the current platform are all in operation and account accounts cannot be allocated");
                }

                if (collectorList.isEmpty()) {
                    throw new RuntimeException(platform + ":" + registryValue + "There is currently no collector running");
                }

                // Apply freeCloudAccountCount limit if specified
                int accountLimit = MAX_ACCOUNT_COUNT;
                if (freeCloudAccountCount != null && freeCloudAccountCount > 0) {
                    accountLimit = Math.min(freeCloudAccountCount, MAX_ACCOUNT_COUNT);
                }

                if (collectorList.size() != 1 && list.size() > collectorList.size()) {
                    list = list.stream().limit(Math.min(list.size() / collectorList.size(), accountLimit)).toList();
                } else {
                    list = list.stream().limit(accountLimit).toList();
                }
                // Re-read the candidate under the account row lock before issuing credentials or a new record.
                list = list.stream().sorted(Comparator.comparing(CloudAccountPO::getCloudAccountId)).map(candidate ->
                                cloudAccountMapper.lockEligibleTaskAccount(candidate.getCloudAccountId(), platform, sites))
                        .filter(Objects::nonNull)
                        .filter(account -> !Status.running.name().equals(account.getCollectorStatus()))
                        .toList();
            }

            List<AgentCloudAccountVO> collect = new ArrayList<>();
            for (CloudAccountPO account : list) {
                if (StringUtils.isNotBlank(account.getCredentialsJson())) {
                    collect.add(AgentCloudAccountVO.build(account, agentRegistryPO));
                    bindAccount(account, agentRegistryPO);
                    cloudAccountMapper.setCollectionState(account.getId(), Status.running.name(), null);
                }
            }
            return new ApiResponse<>(collect);
        } catch (Exception e) {
            log.error("Failed to assign collector accounts", e);
            throw new BizException("Failed to obtain cloud account");
        } finally {
            dbDistributedLockUtil.releaseLock(lockKey);
        }
    }

    private void bindAccount(CloudAccountPO account, AgentRegistryPO agent) {
        if (agentRegistryCloudAccountMapper.findOne(agent.getId(), account.getCloudAccountId()) == null) {
            AgentRegistryCloudAccountPO binding = new AgentRegistryCloudAccountPO();
            binding.setAgentRegistryId(agent.getId());
            binding.setCloudAccountId(account.getCloudAccountId());
            binding.setRegistryValue(agent.getRegistryValue());
            binding.setPlatform(agent.getPlatform());
            agentRegistryCloudAccountMapper.insertSelective(binding);
        }
    }

    @Transactional
    @Override
    public void exitAgent(Long registryId) {
        AgentRegistryPO selected = agentRegistryMapper.selectByPrimaryKey(registryId);
        if (selected == null) {
            throw new BizException("Collector not found");
        }
        String onceToken = selected.getOnceToken();
        AgentRegistryTokenPO enrollment = agentRegistryTokenMapper.lockByToken(onceToken);
        if (enrollment != null) {
            enrollment.setUsed(2);
            agentRegistryTokenMapper.updateByPrimaryKeySelective(enrollment);
        }
        List<AgentRegistryPO> agentRegistryPOList = agentRegistryMapper.findListByOnceToken(onceToken);
        for (AgentRegistryPO agentRegistryPO : agentRegistryPOList) {
            agentRegistryPO.setStatus(Status.exit.name());
            agentRegistryMapper.updateByPrimaryKeySelective(agentRegistryPO);
        }
    }

    @Override
    public void acceptSupportResourceType(AcceptSupportResourceTypeRequest request) {
        PlatformType platformType = PlatformType.getPlatformType(request.getPlatform());
        if (platformType == null) {
            throw new RuntimeException("Unsupported platform type, please add it on the server side");
        }

        // Create or update platform information
        int count = platformMapper.findOne(request.getPlatform());
        PlatformPO platformPO = new PlatformPO();
        platformPO.setPlatform(request.getPlatform());
        platformPO.setPlatformName(request.getPlatformName());
        if (count == 0) {
            platformMapper.insertSelective(platformPO);
        } else {
            platformMapper.updateByPrimaryKeySelective(platformPO);
        }


        for (AcceptSupportResourceTypeRequest.Resource resource : request.getResourceList()) {
            // Create or update an asset type
            ResourcePO existPO = resourceMapper.findOne(request.getPlatform(), resource.getResourceType());
            if (existPO == null) {
                ResourcePO resourcePO = new ResourcePO();
                resourcePO.setResourceType(resource.getResourceType());
                resourcePO.setResourceName(resource.getResourceTypeName());
                resourcePO.setPlatform(request.getPlatform());
                resourcePO.setResourceGroupType(resource.getResourceGroupType());
                resourceMapper.insertSelective(resourcePO);
            } else {
                existPO.setResourceName(resource.getResourceTypeName());
                existPO.setResourceGroupType(resource.getResourceGroupType());
                resourceMapper.updateByPrimaryKeySelective(existPO);
            }
        }
    }


    private final Lock lock = new ReentrantLock();

    public void log(String token, LogRequest logRequest) {
        AgentRegistryPO agent = requireCollector(token);
        if ("ACCOUNT".equals(logRequest.getType())) {
            if (!agent.getPlatform().equals(logRequest.getPlatform())) {
                throw new BizException("Collector platform mismatch");
            }
            requireAssignment(agent, logRequest.getCloudAccountId(), logRequest.getCollectRecordId(),
                    collectorRecordMapper.findLastOne(logRequest.getCloudAccountId(), agent.getPlatform()));
        } else if (!"SYSTEM".equals(logRequest.getType()) || logRequest.getCloudAccountId() != null
                || logRequest.getCollectRecordId() != null) {
            throw new BizException("Invalid collector log scope");
        }

        if (StringUtils.isBlank(logRequest.getUniqueKey())) {
            throw new BizException("Missing collector log key");
        }
        String logKey = "device:" + agent.getId() + ":" + DigestUtils.sha256Hex(logRequest.getUniqueKey());

        lock.lock();
        try {
            CollectorLogPO collectorLogPO = collectorLogMapper.findByUniqueKey(logKey);
            if (collectorLogPO == null) {
                collectorLogPO = new CollectorLogPO();
                collectorLogPO.setUniqueKey(logKey);
                collectorLogPO.setLevel(logRequest.getLevel());
                collectorLogPO.setTime(logRequest.getTime());
                collectorLogPO.setPlatform(logRequest.getPlatform());
                collectorLogPO.setCloudAccountId(logRequest.getCloudAccountId());
                collectorLogPO.setResourceType(logRequest.getResourceType());
                collectorLogPO.setType(logRequest.getType());
                collectorLogPO.setMessage(logRequest.getMessage());
                collectorLogPO.setCollectorRecordId(logRequest.getCollectRecordId());
                collectorLogPO.setDescription(logRequest.getDescription());
                collectorLogMapper.insertSelective(collectorLogPO);
            } else {
                if (!Objects.equals(collectorLogPO.getCollectorRecordId(), logRequest.getCollectRecordId())
                        || !Objects.equals(collectorLogPO.getCloudAccountId(), logRequest.getCloudAccountId())
                        || !Objects.equals(collectorLogPO.getType(), logRequest.getType())) {
                    throw new BizException("Collector log scope mismatch");
                }
                collectorLogPO.setTime(logRequest.getTime());
                collectorLogPO.setCollectorRecordId(logRequest.getCollectRecordId());
                collectorLogMapper.updateByPrimaryKeySelective(collectorLogPO);
            }
        } finally {
            lock.unlock();
        }
    }

    @Transactional(rollbackFor = RuntimeException.class)
    @Override
    public void runningStartSignal(String token, String cloudAccountId, CollectRecordInfo collectRecordInfo) {
        AgentRegistryPO agent = requireCollector(token);
        if (collectRecordInfo == null || !Objects.equals(cloudAccountId, collectRecordInfo.getCloudAccountId())
                || !agent.getPlatform().equals(collectRecordInfo.getPlatform())) {
            throw new BizException("Collector start scope mismatch");
        }
        CloudAccountPO account = requireEnabledAccount(agent, cloudAccountId);
        CollectorRecordPO record = requireAssignment(agent, cloudAccountId, collectRecordInfo.getCollectRecordId(),
                collectorRecordMapper.lockLatestForAccount(cloudAccountId, agent.getPlatform()));
        CollectRecordInfo previous = JSON.parseObject(record.getCollectRecordInfo(), CollectRecordInfo.class);
        if (previous != null && previous.getEnableCollection() != null) {
            return; // A retry must not mark already-reported resources for deletion again.
        }
        if (collectRecordInfo.getEnableCollection() == null) {
            throw new BizException("Missing collection decision");
        }
        record.setStartTime(new Date());
        record.setCollectRecordInfo(JSON.toJSONString(collectRecordInfo, SerializerFeature.WriteMapNullValue));
        collectorRecordMapper.updateByPrimaryKeySelective(record);

        if (Boolean.TRUE.equals(collectRecordInfo.getEnableCollection())) {
            cloudAccountMapper.setCollectionState(account.getId(), Status.running.name(), new Date());
            delResourceService.preDeleteByCloudAccountId(account.getCloudAccountId(), agent.getPlatform());
        }
    }

    @Transactional(rollbackFor = RuntimeException.class)
    @Override
    public void runningFinishSignal(String token, String cloudAccountId, Long recordId, Long taskId) {
        AgentRegistryPO agent = requireCollector(token);
        CloudAccountPO account = requireEnabledAccount(agent, cloudAccountId);
        CollectorRecordPO collectorRecordPO = requireAssignment(agent, cloudAccountId, recordId,
                collectorRecordMapper.lockLatestForAccount(cloudAccountId, agent.getPlatform()));
        if (taskId != null && taskId > 0) {
            if (collectorTaskMapper.completeOwnedTask(taskId, cloudAccountId, agent.getPlatform(), agent.getRegistryValue()) != 1) {
                throw new BizException("Collector task scope mismatch");
            }
        }
        cloudAccountMapper.setCollectionState(account.getId(), Status.waiting.name(), new Date());

        // update collector record
        collectorRecordPO.setEndTime(new Date());
        collectorRecordMapper.updateByPrimaryKeySelective(collectorRecordPO);

        // delete historical collect record
        CollectorRecordDTO collectorRecordDTO = CollectorRecordDTO.builder().cloudAccountId(cloudAccountId).platform(agent.getPlatform()).build();
        List<CollectorRecordPO> list = collectorRecordMapper.findList(collectorRecordDTO);

        final int storeRecordCount = 10;
        // Only the last 10 records are retained
        if (list.size() > storeRecordCount) {
            list = list.stream().sorted(Comparator.comparing(CollectorRecordPO::getId).reversed()).skip(storeRecordCount).toList();
            for (CollectorRecordPO po : list) {
                collectorRecordMapper.deleteByPrimaryKey(po.getId());
                collectorLogMapper.deleteByRecordId(po.getId());
            }
        }

        log.info("Cloud account collection finished, cloudAccountId:{}", cloudAccountId);

        CollectRecordInfo info = JSON.parseObject(collectorRecordPO.getCollectRecordInfo(), CollectRecordInfo.class);
        if (info != null && Boolean.TRUE.equals(info.getEnableCollection())) {
            SchedulerManager.getScheduler().schedule(() -> {
                try {
                    if (clearJob.commitDeleteResourceByCloudAccount(cloudAccountId, agent.getPlatform(), recordId)) {
                        accountScanJob.scanByCloudAccountId(cloudAccountId, agent.getPlatform());
                    }
                } catch (Exception e) {
                    log.error("Failed to clean up and scan account {}", cloudAccountId, e);
                }
            }, 60, TimeUnit.SECONDS);
        }
    }


    /**
     * Agent health check
     */
    @Transactional(rollbackFor = Exception.class)
    @Override
    public void HealthCheck() {
        List<AgentRegistryPO> list = agentRegistryMapper
                .findListByStatusList(List.of(Status.valid.name(), Status.unusual.name(), Status.exit.name()));
        list.forEach(agentRegistryPO -> {

            if (agentRegistryPO.getStatus().equals(Status.exit.name())) {
                agentRegistryMapper.deleteByPrimaryKey(agentRegistryPO.getId());
                releaseAccounts(agentRegistryPO.getId());
                return;
            }

            // If the patient is in a healthy state, a heartbeat of 1 minute will be changed to unhealthy.
            if (agentRegistryPO.getStatus().equals(Status.valid.name())) {
                if (System.currentTimeMillis() - agentRegistryPO.getRegistryTime().getTime() > 60 * 1000) {
                    agentRegistryMapper.transitionHealth(agentRegistryPO, Status.unusual.name());
                }
                return;
            }

            // Unhealthy, no heartbeat within 5 minutes will be changed to offline
            if (agentRegistryPO.getStatus().equals(Status.unusual.name())) {
                if (System.currentTimeMillis() - agentRegistryPO.getRegistryTime().getTime() > 5 * 60 * 1000) {
                    if (agentRegistryMapper.transitionHealth(agentRegistryPO, Status.invalid.name()) != 0) {
                        // Keep the device session stable when the same installation reconnects.
                        releaseAccounts(agentRegistryPO.getId());
                    }
                }
            }
        });
    }

    private void releaseAccounts(Long id) {
        List<AgentRegistryCloudAccountPO> agentRegistryCloudAccountPOList = agentRegistryCloudAccountMapper
                .findList(id);
        // Change the detection status of the corresponding account account to pending detection
        if (!agentRegistryCloudAccountPOList.isEmpty()) {
            for (AgentRegistryCloudAccountPO po : agentRegistryCloudAccountPOList) {
                CloudAccountPO account = cloudAccountMapper.lockEligibleTaskAccount(po.getCloudAccountId(), po.getPlatform(), null);
                agentRegistryCloudAccountMapper.deleteByPrimaryKey(po.getId());
                if (account == null) {
                    continue;
                }
                CollectorRecordPO latest = collectorRecordMapper.lockLatestForAccount(po.getCloudAccountId(), po.getPlatform());
                if (latest != null && latest.getEndTime() == null
                        && Objects.equals(latest.getRegistryValue(), po.getRegistryValue())
                        && Objects.equals(latest.getPlatform(), po.getPlatform())) {
                    cloudAccountMapper.releaseOwnedCollection(po.getCloudAccountId(), po.getPlatform(), latest.getId(), po.getRegistryValue());
                    latest.setEndTime(new Date());
                    collectorRecordMapper.updateByPrimaryKeySelective(latest);
                }
            }
        }
    }

    @Override
    public void initCloudAccountCollectStatus() {
        cloudAccountMapper.resetExpiredCollections();
    }

    @Override
    public List<TaskResp> listCollectorTask(String persistentToken, String registryValue, String platform, List<String> sites) throws Exception {
        AgentRegistryPO agentRegistryPO = checkPersistentToken(platform, registryValue, persistentToken);
        if (agentRegistryPO.getSecretKey() == null) {
            throw new RuntimeException(platform + ":" + registryValue + "SecretKey not exist");
        }

        return collectorTaskRepository.lockTask(agentRegistryPO.getRegistryValue(), platform, sites);
    }
}
