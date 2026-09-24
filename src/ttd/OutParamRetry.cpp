#include "OutParamRetry.hpp"

#include "Memory.hpp"

namespace ttdyara::ttd {
    namespace {
        uint32_t threadKeyOf(TTD::Replay::IThreadView const* thread) {
            return static_cast<uint32_t>(thread->GetThreadInfo().UniqueId);
        }

        // Both out-params are page granular by contract, so an unaligned value is still the
        // caller's own request rather than the kernel's answer, and is not worth stopping on
        bool looksLikeKernelValue(uint64_t value) {
            return value != 0 && (value % 0x1000) == 0;
        }
    }

    size_t OutParamRetry::add(uint64_t address, TTD::Replay::UniqueThreadId threadId, uint32_t pointerSize, uint32_t attempts) {
        uint32_t const key = static_cast<uint32_t>(threadId);
        std::vector<size_t>& outstanding = this->m_byThread[key];

        // A wrapper reuses one stack local for every call it makes. Once a later call has claimed
        // this slot, an older request watching it would pick up the newer call's value, so the
        // older one is retired unresolved and left to the slower paths.
        for (size_t i = outstanding.size(); i-- > 0; ) {
            if (this->m_requests[outstanding[i]].address != address) continue;

            this->m_requests[outstanding[i]].outstanding = false;
            outstanding[i] = outstanding.back();
            outstanding.pop_back();
            --this->m_pending;
        }

        size_t const token = this->m_requests.size();
        this->m_requests.push_back(Request{ address, 0, pointerSize, attempts, true });

        outstanding.push_back(token);
        ++this->m_pending;

        return token;
    }

    void OutParamRetry::retire(uint32_t threadKey, size_t slot) {
        std::vector<size_t>& outstanding = this->m_byThread[threadKey];

        this->m_requests[outstanding[slot]].outstanding = false;
        outstanding[slot] = outstanding.back();
        outstanding.pop_back();
        --this->m_pending;
    }

    void OutParamRetry::onThreadEvent(TTD::Replay::IThreadView const* thread) {
        uint32_t const key = threadKeyOf(thread);

        auto entry = this->m_byThread.find(key);
        if (entry == this->m_byThread.end() || entry->second.empty()) return;

        // Walked backwards so retiring an entry can swap the tail into its place
        for (size_t i = entry->second.size(); i-- > 0; ) {
            Request& request = this->m_requests[entry->second[i]];

            uint64_t value = 0;
            if (readPointer(thread, TTD::GuestAddress{ request.address }, request.pointerSize, value) && looksLikeKernelValue(value)) {
                request.value = value;
                this->retire(key, i);
                continue;
            }

            if (--request.attemptsLeft == 0) this->retire(key, i);
        }
    }

    void OutParamRetry::reset() {
        this->m_requests.clear();
        this->m_byThread.clear();
        this->m_pending = 0;
    }
}
