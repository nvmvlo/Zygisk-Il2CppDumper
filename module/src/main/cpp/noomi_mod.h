#pragma once
// Included from il2cpp_dump.cpp right after `static uint64_t il2cpp_base = 0;`
// Needs: il2cpp API pointers (DO_API block), il2cpp_base, LOGI/LOGW/LOGE from log.h.
#include <cerrno>
#include <cinttypes>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace noomi {

// ---- build-dependent values: all from dump.cs of build 2.5.8 (code 91), dumped 2026-11-28 05:55 ----
// [rva 0x2a1e330 | build 2.5.8-91 | dump 2026-11-28 | NoomiController.FixedUpdate | not verified live]
static constexpr uint64_t kRvaFixedUpdate = 0x2a1e330;
// [field +0xf0 | build 2.5.8-91 | dump 2026-11-28 | NoomiController.RegrabThresholdDistance, Single | meaning is a hypothesis]
static constexpr uint32_t kOffRegrab = 0xf0;
// [field +0x179..+0x17f | build 2.5.8-91 | dump 2026-11-28 | Stick Unstick Twist TwistLeft TwistRight Arch LetGo, Boolean each | not verified live]
static constexpr uint32_t kOffInput = 0x179;
static constexpr int kInputCount = 7;

static constexpr float kRegrabScaleDefault = 3.0f;
static constexpr uint32_t kMaxTicks = 1u << 20;

typedef void (*TickFn)(void *, const void *);
typedef void (*SetModeFn)(int32_t, const void *);
typedef int32_t (*GetModeFn)(const void *);
typedef void (*SimFn)(float, const void *);
typedef float (*GetDtFn)(const void *);

struct State {
    std::string dir;
    TickFn orig = nullptr;
    SetModeFn set_mode = nullptr;
    GetModeFn get_mode = nullptr;
    SimFn simulate = nullptr;
    GetDtFn get_dt = nullptr;
    float regrab_scale = kRegrabScaleDefault;
    float regrab_orig = NAN;
    int regrab_bad = 0;
    bool paused = false;
    int step_left = 0;
    int saved_mode = 0;
    bool recording = false;
    bool playing = false;
    size_t play_pos = 0;
    std::vector<uint8_t> tape;
    uint32_t ticks = 0;
    int64_t last_cmd_key = 0;
    bool first_tick_logged = false;
};
static State g_st;

// ---------------- arm64 inline hook ----------------

static bool reloc_unsupported(uint32_t i) {
    if ((i & 0x7C000000u) == 0x14000000u) return true;  // B, BL
    if ((i & 0xFF000010u) == 0x54000000u) return true;  // B.cond
    if ((i & 0x7E000000u) == 0x34000000u) return true;  // CBZ, CBNZ
    if ((i & 0x7E000000u) == 0x36000000u) return true;  // TBZ, TBNZ
    if ((i & 0x3B000000u) == 0x18000000u) return true;  // LDR literal
    uint32_t r = i & 0xFFFFFC1Fu;
    return r == 0xD61F0000u || r == 0xD63F0000u || r == 0xD65F0000u;  // BR, BLR, RET
}

// Copies the first four instructions of target into an executable trampoline, relocating
// ADR/ADRP into literal loads, then jumps back to target+16. Refuses anything else PC-relative.
static bool build_trampoline(const uint8_t *target, uint32_t **out) {
    uint32_t orig[4];
    memcpy(orig, target, sizeof orig);
    void *mem = mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        LOGE("noomi: trampoline mmap failed errno %d", errno);
        return false;
    }
    uint32_t *tr = static_cast<uint32_t *>(mem);
    uint64_t lit[4] = {0, 0, 0, 0};
    for (int k = 0; k < 4; ++k) {
        uint32_t i = orig[k];
        uint64_t pc = reinterpret_cast<uint64_t>(target) + 4u * k;
        if ((i & 0x9F000000u) == 0x90000000u || (i & 0x9F000000u) == 0x10000000u) {
            int64_t imm = ((int64_t) ((i >> 5) & 0x7FFFFu) << 2) | (int64_t) ((i >> 29) & 3u);
            imm = (imm << 43) >> 43;
            lit[k] = (i & 0x80000000u) ? ((pc & ~0xFFFull) + ((uint64_t) imm << 12))
                                       : (pc + (uint64_t) imm);
            tr[k] = 0x58000000u | ((uint32_t) (8 + k) << 5) | (i & 0x1Fu);  // ldr xd, literal
        } else if (reloc_unsupported(i)) {
            LOGE("noomi: prologue insn %d = 0x%08x is PC-relative, cannot relocate", k, i);
            munmap(mem, 4096);
            return false;
        } else {
            tr[k] = i;
        }
    }
    tr[4] = 0x58000050u;  // ldr x16, #8
    tr[5] = 0xD61F0200u;  // br x16
    uint64_t back = reinterpret_cast<uint64_t>(target) + 16;
    memcpy(reinterpret_cast<uint8_t *>(tr) + 24, &back, 8);
    memcpy(reinterpret_cast<uint8_t *>(tr) + 32, lit, sizeof lit);
    __builtin___clear_cache(reinterpret_cast<char *>(tr), reinterpret_cast<char *>(tr) + 64);
    *out = tr;
    return true;
}

static bool patch_jump(uint8_t *target, void *dest) {
    uintptr_t page = reinterpret_cast<uintptr_t>(target) & ~static_cast<uintptr_t>(4095);
    size_t len = (reinterpret_cast<uintptr_t>(target) + 16 > page + 4096) ? 8192 : 4096;
    if (mprotect(reinterpret_cast<void *>(page), len, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGE("noomi: mprotect rwx failed errno %d", errno);
        return false;
    }
    const uint32_t code[2] = {0x58000050u, 0xD61F0200u};  // ldr x16, #8 ; br x16
    memcpy(target + 8, &dest, 8);
    memcpy(target, code, 8);
    __builtin___clear_cache(reinterpret_cast<char *>(target), reinterpret_cast<char *>(target) + 16);
    mprotect(reinterpret_cast<void *>(page), len, PROT_READ | PROT_EXEC);
    return true;
}

// ---------------- tape (input record/replay) ----------------

static uint8_t pack_in(const uint8_t *in) {
    uint8_t m = 0;
    for (int i = 0; i < kInputCount; ++i)
        if (in[i]) m |= static_cast<uint8_t>(1u << i);
    return m;
}

static void unpack_in(uint8_t *in, uint8_t m) {
    for (int i = 0; i < kInputCount; ++i) in[i] = (m >> i) & 1u;
}

static std::string tape_path() { return g_st.dir + "/files/noomi_tas.bin"; }

static void save_tape() {
    FILE *f = fopen(tape_path().c_str(), "wb");
    if (!f) {
        LOGE("noomi: cannot write tape errno %d", errno);
        return;
    }
    uint32_t n = static_cast<uint32_t>(g_st.tape.size());
    fwrite("NTS1", 1, 4, f);
    fwrite(&n, 4, 1, f);
    if (n) fwrite(g_st.tape.data(), 1, n, f);
    fclose(f);
    LOGI("noomi: tape saved, %u ticks", n);
}

static bool load_tape() {
    FILE *f = fopen(tape_path().c_str(), "rb");
    if (!f) {
        LOGE("noomi: no tape errno %d", errno);
        return false;
    }
    char magic[4];
    uint32_t n = 0;
    bool ok = fread(magic, 1, 4, f) == 4 && memcmp(magic, "NTS1", 4) == 0 &&
              fread(&n, 4, 1, f) == 1 && n > 0 && n <= kMaxTicks;
    if (ok) {
        g_st.tape.assign(n, 0);
        ok = fread(g_st.tape.data(), 1, n, f) == n;
    }
    fclose(f);
    if (!ok) {
        g_st.tape.clear();
        LOGE("noomi: tape invalid");
        return false;
    }
    LOGI("noomi: tape loaded, %u ticks", n);
    return true;
}

// ---------------- commands: files/cmd holds one line, e.g. "pause", "step 5" ----------------

static void handle_cmd(const char *line) {
    State &s = g_st;
    char verb[16] = {0};
    int n = 1;
    if (sscanf(line, "%15s %d", verb, &n) < 1) return;
    if (n < 1) n = 1;
    if (n > 100000) n = 100000;
    const bool can_pause = s.set_mode && s.simulate && s.get_dt;
    if (!strcmp(verb, "pause")) {
        if (!can_pause) {
            LOGW("noomi: pause gated, Physics/Time methods not resolved");
        } else if (!s.paused) {
            s.saved_mode = s.get_mode ? s.get_mode(nullptr) : 0;
            s.set_mode(2, nullptr);  // SimulationMode.Script
            s.paused = true;
            s.step_left = 0;
            LOGI("noomi: paused (saved simulationMode %d)", s.saved_mode);
        }
    } else if (!strcmp(verb, "resume")) {
        if (s.paused) {
            s.set_mode(s.saved_mode, nullptr);
            s.paused = false;
            s.step_left = 0;
            LOGI("noomi: resumed");
        }
    } else if (!strcmp(verb, "step")) {
        if (s.paused) {
            s.step_left += n;
            LOGI("noomi: step +%d, queued %d", n, s.step_left);
        } else {
            LOGW("noomi: step needs pause first");
        }
    } else if (!strcmp(verb, "rec")) {
        if (s.playing) {
            LOGW("noomi: rec refused while playing");
        } else {
            s.tape.clear();
            s.recording = true;
            LOGI("noomi: recording");
        }
    } else if (!strcmp(verb, "play")) {
        if (!s.recording && load_tape()) {
            s.playing = true;
            s.play_pos = 0;
            LOGI("noomi: playing");
        }
    } else if (!strcmp(verb, "stop")) {
        if (s.recording) {
            s.recording = false;
            save_tape();
        }
        if (s.playing) {
            s.playing = false;
            LOGI("noomi: play stopped at %zu", s.play_pos);
        }
    } else if (!strcmp(verb, "status")) {
        LOGI("noomi: status paused=%d step_left=%d rec=%d play=%d tape=%zu regrab_orig=%f scale=%f ticks=%u",
             s.paused, s.step_left, s.recording, s.playing, s.tape.size(), s.regrab_orig,
             s.regrab_scale, s.ticks);
    } else {
        LOGW("noomi: unknown cmd '%s'", verb);
    }
}

static void poll_cmd() {
    std::string path = g_st.dir + "/files/cmd";
    struct stat st;
    if (stat(path.c_str(), &st) != 0) return;
    int64_t key = static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000ll + st.st_mtim.tv_nsec;
    if (key == g_st.last_cmd_key) return;
    g_st.last_cmd_key = key;
    char line[64] = {0};
    FILE *f = fopen(path.c_str(), "r");
    if (!f) {
        LOGE("noomi: cmd unreadable errno %d", errno);
        return;
    }
    if (!fgets(line, sizeof line, f)) line[0] = 0;
    fclose(f);
    unlink(path.c_str());
    handle_cmd(line);
}

// ---------------- the hook ----------------

static bool plausible_obj(const void *p) {
    uint64_t v = reinterpret_cast<uint64_t>(p) & 0x00FFFFFFFFFFFFFFull;
    return v > 0x10000 && v < 0x0000800000000000ull && (v & 7) == 0;
}

static void apply_regrab(uint8_t *obj) {
    State &s = g_st;
    float *p = reinterpret_cast<float *>(obj + kOffRegrab);
    float v = *p;
    if (std::isnan(s.regrab_orig)) {
        if (std::isfinite(v) && v > 0.0f && v < 100.0f) {
            s.regrab_orig = v;
            LOGI("noomi: RegrabThresholdDistance original %f, scale %f", v, s.regrab_scale);
        } else {
            if (s.regrab_bad++ < 3) LOGW("noomi: RegrabThresholdDistance implausible %f, skipped", v);
            return;
        }
    }
    float want = s.regrab_orig * s.regrab_scale;
    if (v != want) *p = want;
}

static void hook_fixed_update(void *self, const void *mi) {
    State &s = g_st;
    if (!plausible_obj(self)) {
        s.orig(self, mi);
        return;
    }
    uint8_t *obj = static_cast<uint8_t *>(self);
    if (!s.first_tick_logged) {
        s.first_tick_logged = true;
        LOGI("noomi: hook live, self %p", self);
    }
    if ((s.ticks++ % 10u) == 0) poll_cmd();
    apply_regrab(obj);
    if (s.paused) {
        if (s.step_left <= 0) return;
        s.step_left--;
    }
    uint8_t *in = obj + kOffInput;
    if (s.playing) {
        if (s.play_pos < s.tape.size()) {
            unpack_in(in, s.tape[s.play_pos++]);
        } else {
            s.playing = false;
            LOGI("noomi: tape finished");
        }
    } else if (s.recording && s.tape.size() < kMaxTicks) {
        s.tape.push_back(pack_in(in));
    }
    s.orig(obj, mi);
    if (s.paused) s.simulate(s.get_dt(nullptr), nullptr);
}

// ---------------- resolution and install ----------------

static Il2CppClass *find_class(const char *ns, const char *name) {
    size_t n = 0;
    auto domain = il2cpp_domain_get();
    auto asms = il2cpp_domain_get_assemblies(domain, &n);
    for (size_t i = 0; i < n; ++i) {
        auto image = il2cpp_assembly_get_image(asms[i]);
        auto k = il2cpp_class_from_name(image, ns, name);
        if (k) return k;
    }
    return nullptr;
}

static void *resolve(Il2CppClass *k, const char *name, int argc, const char *what) {
    void *p = nullptr;
    if (k) {
        auto m = il2cpp_class_get_method_from_name(k, name, argc);
        if (m) p = reinterpret_cast<void *>(m->methodPointer);
    }
    LOGI("noomi: %s -> %p (rva 0x%" PRIx64 ")", what, p,
         p ? reinterpret_cast<uint64_t>(p) - il2cpp_base : (uint64_t) 0);
    return p;
}

static void load_cfg() {
    std::string path = g_st.dir + "/files/noomi.cfg";
    FILE *f = fopen(path.c_str(), "r");
    if (f) {
        char line[128];
        while (fgets(line, sizeof line, f)) {
            float v;
            if (sscanf(line, "regrab_scale=%f", &v) == 1 && std::isfinite(v) && v >= 0.1f && v <= 50.0f)
                g_st.regrab_scale = v;
        }
        fclose(f);
    }
    LOGI("noomi: regrab_scale %f (cfg %s)", g_st.regrab_scale, f ? "read" : "absent");
}

static void start(const char *outDir) {
    State &s = g_st;
    s.dir = outDir;
    load_cfg();
    Il2CppClass *nc = find_class("", "NoomiController");
    Il2CppClass *physics = find_class("UnityEngine", "Physics");
    Il2CppClass *timec = find_class("UnityEngine", "Time");
    void *fu = resolve(nc, "FixedUpdate", 0, "NoomiController.FixedUpdate");
    if (!fu) {
        LOGE("noomi: NoomiController.FixedUpdate not found, mod off");
        return;
    }
    uint64_t rva = reinterpret_cast<uint64_t>(fu) - il2cpp_base;
    if (rva != kRvaFixedUpdate) {
        LOGE("noomi: build mismatch, FixedUpdate rva 0x%" PRIx64 " != dump 0x%" PRIx64 ", offsets stale, mod off",
             rva, kRvaFixedUpdate);
        return;
    }
    s.set_mode = reinterpret_cast<SetModeFn>(resolve(physics, "set_simulationMode", 1, "Physics.set_simulationMode"));
    s.get_mode = reinterpret_cast<GetModeFn>(resolve(physics, "get_simulationMode", 0, "Physics.get_simulationMode"));
    s.simulate = reinterpret_cast<SimFn>(resolve(physics, "Simulate", 1, "Physics.Simulate"));
    s.get_dt = reinterpret_cast<GetDtFn>(resolve(timec, "get_fixedDeltaTime", 0, "Time.get_fixedDeltaTime"));

    uint32_t *tr = nullptr;
    if (!build_trampoline(static_cast<uint8_t *>(fu), &tr)) {
        LOGE("noomi: trampoline failed, mod off");
        return;
    }
    s.orig = reinterpret_cast<TickFn>(tr);
    if (!patch_jump(static_cast<uint8_t *>(fu), reinterpret_cast<void *>(&hook_fixed_update))) {
        s.orig = nullptr;
        munmap(tr, 4096);
        LOGE("noomi: patch failed, mod off");
        return;
    }
    LOGI("noomi: hook installed, waiting for FixedUpdate ticks");
}

}  // namespace noomi
