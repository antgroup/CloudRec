package com.alipay.dao.mapper;

import com.alipay.dao.po.CollectorTaskPO;
import org.apache.ibatis.annotations.Param;

import java.util.List;

public interface CollectorTaskMapper {
    int deleteByPrimaryKey(Long id);

    int insertSelective(CollectorTaskPO row);

    CollectorTaskPO selectByPrimaryKey(Long id);

    int updateByPrimaryKeySelective(CollectorTaskPO row);

    List<CollectorTaskPO> findClaimable(@Param("platform") String platform, @Param("sites") List<String> sites, @Param("limit") int limit);

    int claim(@Param("task") CollectorTaskPO task, @Param("device") String device);

    int deleteByCloudAccountId(String cloudAccountId);

    int completeOwnedTask(@Param("id") Long id, @Param("account") String account,
                          @Param("platform") String platform, @Param("device") String device);

    int startOwnedTask(@Param("id") Long id, @Param("platform") String platform,
                        @Param("device") String device);

    List<CollectorTaskPO> findByIds(List<Long> idList);

    List<CollectorTaskPO> findListByCloudAccount(@Param("cloudAccountId") String cloudAccountId, @Param("taskType") String taskType, @Param("statusList") List<String> statusList);
}