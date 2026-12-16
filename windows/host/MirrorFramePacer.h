// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <algorithm>
#include <cstdint>
#include <utility>

namespace lumabridge::host {

struct MirrorPacerMetricsSnapshot
{
    uint32_t TargetFps{60U};
    uint64_t FramesSelectedForEncode{0ULL};
    uint64_t FramesSkippedByPacer{0ULL};
    uint64_t FramesDiscardedForBlankHold{0ULL};
    uint64_t FramesDiscardedAtShutdown{0ULL};
    bool HasPendingFrame{false};
};

/// Deterministic, monotonic pre-encoder frame pacer using rational QPC slot scheduling.
/// Never synthesizes duplicate frames when the capture source is idle; keeps at most one
/// pending latest frame so high-refresh monitors (e.g. 165 Hz) pace cleanly to 60 FPS.
template <typename FrameT>
class MirrorFramePacer final
{
public:
    explicit MirrorFramePacer(uint32_t targetFps = 60U, uint64_t qpcFrequency = 10000000ULL) noexcept
    {
        Configure(targetFps, qpcFrequency);
    }

    void Configure(uint32_t targetFps, uint64_t qpcFrequency) noexcept
    {
        m_targetFps = (targetFps == 0U) ? 60U : (std::min)(targetFps, 240U);
        m_qpcFreq = (qpcFrequency == 0ULL) ? 10000000ULL : qpcFrequency;
        m_periodTicks = (std::max)(1ULL, m_qpcFreq / static_cast<uint64_t>(m_targetFps));
        Reset();
    }

    void Reset() noexcept
    {
        m_hasAnchor = false;
        m_anchorQpc = 0ULL;
        m_slotIndex = 0ULL;
        m_pending = FrameT{};
        m_hasPending = false;
        m_metrics = MirrorPacerMetricsSnapshot{};
        m_metrics.TargetFps = m_targetFps;
    }

    uint32_t TargetFps() const noexcept
    {
        return m_targetFps;
    }

    bool OnFrameAcquired(FrameT&& frame, uint64_t nowQpc, FrameT& outEmit) noexcept
    {
        if (!m_hasAnchor)
        {
            m_hasAnchor = true;
            m_anchorQpc = nowQpc;
            m_slotIndex = 1ULL;
            outEmit = std::move(frame);
            ++m_metrics.FramesSelectedForEncode;
            m_metrics.HasPendingFrame = false;
            return true;
        }

        const uint64_t dueQpc = ComputeDueQpc();
        if (nowQpc >= dueQpc)
        {
            if (m_hasPending)
            {
                m_pending = FrameT{};
                m_hasPending = false;
                ++m_metrics.FramesSkippedByPacer;
            }
            AdvanceScheduleOnEmit(nowQpc, dueQpc);
            outEmit = std::move(frame);
            ++m_metrics.FramesSelectedForEncode;
            m_metrics.HasPendingFrame = false;
            return true;
        }

        if (m_hasPending)
        {
            ++m_metrics.FramesSkippedByPacer;
        }
        m_pending = std::move(frame);
        m_hasPending = true;
        m_metrics.HasPendingFrame = true;
        return false;
    }

    bool OnTimeoutOrPoll(uint64_t nowQpc, FrameT& outEmit) noexcept
    {
        if (!m_hasPending || !m_hasAnchor)
        {
            return false;
        }
        const uint64_t dueQpc = ComputeDueQpc();
        if (nowQpc < dueQpc)
        {
            return false;
        }
        AdvanceScheduleOnEmit(nowQpc, dueQpc);
        outEmit = std::move(m_pending);
        m_pending = FrameT{};
        m_hasPending = false;
        ++m_metrics.FramesSelectedForEncode;
        m_metrics.HasPendingFrame = false;
        return true;
    }

    uint32_t ComputeAcquireTimeoutMs(uint64_t nowQpc, uint32_t maxTimeoutMs = 16U) const noexcept
    {
        const uint32_t clampedMax = (std::max)(1U, maxTimeoutMs);
        if (!m_hasPending || !m_hasAnchor)
        {
            return clampedMax;
        }
        const uint64_t dueQpc = ComputeDueQpc();
        if (nowQpc >= dueQpc)
        {
            return 0U;
        }
        const uint64_t remainingTicks = dueQpc - nowQpc;
        const uint64_t remainingMs = (remainingTicks * 1000ULL) / m_qpcFreq;
        if (remainingMs == 0ULL)
        {
            return 1U;
        }
        return static_cast<uint32_t>((std::min)(remainingMs, static_cast<uint64_t>(clampedMax)));
    }

    void DiscardPendingForBlankHold() noexcept
    {
        if (m_hasPending)
        {
            m_pending = FrameT{};
            m_hasPending = false;
            ++m_metrics.FramesDiscardedForBlankHold;
            m_metrics.HasPendingFrame = false;
        }
        m_hasAnchor = false;
        m_anchorQpc = 0ULL;
        m_slotIndex = 0ULL;
    }

    void RecordDiscardedForBlankHold() noexcept
    {
        ++m_metrics.FramesDiscardedForBlankHold;
    }

    void FlushPendingAtShutdown() noexcept
    {
        if (m_hasPending)
        {
            m_pending = FrameT{};
            m_hasPending = false;
            ++m_metrics.FramesDiscardedAtShutdown;
            m_metrics.HasPendingFrame = false;
        }
    }

    MirrorPacerMetricsSnapshot GetMetricsSnapshot() const noexcept
    {
        return m_metrics;
    }

private:
    uint64_t ComputeDueQpc() const noexcept
    {
        const uint64_t fps = static_cast<uint64_t>(m_targetFps);
        const uint64_t wholeSeconds = m_slotIndex / fps;
        const uint64_t remSlots = m_slotIndex % fps;
        return m_anchorQpc + (wholeSeconds * m_qpcFreq) + ((remSlots * m_qpcFreq) / fps);
    }

    void AdvanceScheduleOnEmit(uint64_t nowQpc, uint64_t dueQpc) noexcept
    {
        // Re-anchor after idle/blank gaps >= 1 frame period to prevent catch-up bursts.
        if (nowQpc >= dueQpc + m_periodTicks)
        {
            m_anchorQpc = nowQpc;
            m_slotIndex = 1ULL;
        }
        else
        {
            ++m_slotIndex;
        }
    }

    uint32_t m_targetFps{60U};
    uint64_t m_qpcFreq{10000000ULL};
    uint64_t m_periodTicks{166666ULL};
    bool m_hasAnchor{false};
    uint64_t m_anchorQpc{0ULL};
    uint64_t m_slotIndex{0ULL};
    FrameT m_pending{};
    bool m_hasPending{false};
    MirrorPacerMetricsSnapshot m_metrics{};
};

} // namespace lumabridge::host
