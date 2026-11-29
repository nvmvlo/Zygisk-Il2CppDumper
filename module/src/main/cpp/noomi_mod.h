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

static constexpr float kRegrabScaleDefault = 1.0f;
// [field +0x158 | build 2.5.8-91 | dump 2026-11-28 | NoomiController.vpa, Rigidbody[] | hypothesis: all ragdoll bodies]
static constexpr uint32_t kOffBodies = 0x158;
static constexpr uint32_t kMaxTicks = 1u << 20;
static constexpr size_t kHistTicks = 1000;
static constexpr size_t kMaxBodies = 32;

struct V3 { float x, y, z; };
struct Q4 { float x, y, z, w; };
struct BodySnap { V3 pos; Q4 rot; V3 vel; V3 ang; };
typedef V3 (*GetV3Fn)(void *, const void *);
typedef void (*SetV3Fn)(void *, V3, const void *);
typedef Q4 (*GetQFn)(void *, const void *);
typedef void (*SetQFn)(void *, Q4, const void *);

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
    GetV3Fn rb_get_pos = nullptr, rb_get_vel = nullptr, rb_get_ang = nullptr;
    SetV3Fn rb_set_pos = nullptr, rb_set_vel = nullptr, rb_set_ang = nullptr;
    GetQFn rb_get_rot = nullptr;
    SetQFn rb_set_rot = nullptr;
    bool can_rewind = false;
    std::vector<BodySnap> hist;
    size_t hist_n = 0, hist_head = 0, hist_count = 0;
    bool rewinding = false;
    int rew_speed = 1;
    uint8_t *cur_obj = nullptr;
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

static bool plausible_obj(const void *p) {
    uint64_t v = reinterpret_cast<uint64_t>(p) & 0x00FFFFFFFFFFFFFFull;
    return v > 0x10000 && v < 0x0000800000000000ull && (v & 7) == 0;
}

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


// ---------------- rewind: per-tick snapshots of the ragdoll rigidbodies ----------------

static bool get_bodies(const uint8_t *obj, void **rbs, size_t *n) {
    void *arr = *reinterpret_cast<void *const *>(obj + kOffBodies);
    if (!plausible_obj(arr)) return false;
    const uint8_t *a = static_cast<const uint8_t *>(arr);
    uint64_t len = *reinterpret_cast<const uint64_t *>(a + 0x18);
    if (len == 0 || len > kMaxBodies) return false;
    void *const *items = reinterpret_cast<void *const *>(a + 0x20);
    for (uint64_t i = 0; i < len; ++i) {
        if (!plausible_obj(items[i])) return false;
        rbs[i] = items[i];
    }
    *n = static_cast<size_t>(len);
    return true;
}

static void push_snapshot(const uint8_t *obj) {
    State &s = g_st;
    if (!s.can_rewind) return;
    void *rbs[kMaxBodies];
    size_t n = 0;
    if (!get_bodies(obj, rbs, &n)) return;
    if (n != s.hist_n) {
        s.hist_n = n;
        s.hist.assign(kHistTicks * n, BodySnap());
        s.hist_head = 0;
        s.hist_count = 0;
        LOGI("noomi: rewind buffer, %zu bodies, %zu ticks", n, kHistTicks);
    }
    BodySnap *row = &s.hist[s.hist_head * n];
    for (size_t i = 0; i < n; ++i) {
        row[i].pos = s.rb_get_pos(rbs[i], nullptr);
        row[i].rot = s.rb_get_rot(rbs[i], nullptr);
        row[i].vel = s.rb_get_vel(rbs[i], nullptr);
        row[i].ang = s.rb_get_ang(rbs[i], nullptr);
    }
    s.hist_head = (s.hist_head + 1) % kHistTicks;
    if (s.hist_count < kHistTicks) s.hist_count++;
}

// Restores the state from k ticks ago and drops those k snapshots (and tape entries).
static bool restore_back(const uint8_t *obj, size_t k) {
    State &s = g_st;
    if (!s.can_rewind || s.hist_count == 0 || k == 0) return false;
    if (k > s.hist_count) k = s.hist_count;
    void *rbs[kMaxBodies];
    size_t n = 0;
    if (!get_bodies(obj, rbs, &n) || n != s.hist_n) return false;
    size_t idx = (s.hist_head + kHistTicks - k) % kHistTicks;
    const BodySnap *row = &s.hist[idx * n];
    for (size_t i = 0; i < n; ++i) {
        s.rb_set_pos(rbs[i], row[i].pos, nullptr);
        s.rb_set_rot(rbs[i], row[i].rot, nullptr);
        s.rb_set_vel(rbs[i], row[i].vel, nullptr);
        s.rb_set_ang(rbs[i], row[i].ang, nullptr);
    }
    s.hist_head = idx;
    s.hist_count -= k;
    if (s.recording) s.tape.resize(s.tape.size() >= k ? s.tape.size() - k : 0);
    if (s.playing) s.play_pos = s.play_pos >= k ? s.play_pos - k : 0;
    return true;
}

static bool enter_pause() {
    State &s = g_st;
    if (!(s.set_mode && s.simulate && s.get_dt)) {
        LOGW("noomi: pause gated, Physics/Time methods not resolved");
        return false;
    }
    if (!s.paused) {
        s.saved_mode = s.get_mode ? s.get_mode(nullptr) : 0;
        s.set_mode(2, nullptr);  // SimulationMode.Script
        s.paused = true;
        s.step_left = 0;
        LOGI("noomi: paused (saved simulationMode %d)", s.saved_mode);
    }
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
    if (!strcmp(verb, "pause")) {
        s.rewinding = false;
        enter_pause();
    } else if (!strcmp(verb, "resume")) {
        s.rewinding = false;
        if (s.paused) {
            s.set_mode(s.saved_mode, nullptr);
            s.paused = false;
            s.step_left = 0;
            LOGI("noomi: resumed");
        }
    } else if (!strcmp(verb, "step")) {
        s.rewinding = false;
        if (s.paused) {
            s.step_left += n;
            LOGI("noomi: step +%d, queued %d", n, s.step_left);
        } else {
            LOGW("noomi: step needs pause first");
        }
    } else if (!strcmp(verb, "rewind")) {
        if (!s.can_rewind) {
            LOGW("noomi: rewind gated, Rigidbody methods not resolved");
        } else if (enter_pause()) {
            s.rewinding = true;
            s.rew_speed = n;
            LOGI("noomi: rewinding x%d, %zu ticks in buffer", n, s.hist_count);
        }
    } else if (!strcmp(verb, "back")) {
        if (!s.can_rewind) {
            LOGW("noomi: back gated, Rigidbody methods not resolved");
        } else if (enter_pause()) {
            s.rewinding = false;
            bool ok = s.cur_obj && restore_back(s.cur_obj, static_cast<size_t>(n));
            LOGI("noomi: back %d -> %s, %zu ticks left", n, ok ? "ok" : "failed", s.hist_count);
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
        LOGI("noomi: status paused=%d step_left=%d rec=%d play=%d tape=%zu hist=%zu regrab_orig=%f scale=%f ticks=%u",
             s.paused, s.step_left, s.recording, s.playing, s.tape.size(), s.hist_count, s.regrab_orig,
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

static void apply_regrab(uint8_t *obj) {
    State &s = g_st;
    if (s.regrab_scale == 1.0f) return;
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
    s.cur_obj = obj;
    if ((s.ticks++ % 2u) == 0) poll_cmd();
    apply_regrab(obj);
    if (s.paused) {
        if (s.rewinding) {
            if (s.hist_count == 0 || !restore_back(obj, static_cast<size_t>(s.rew_speed))) {
                s.rewinding = false;
                LOGI("noomi: rewind stopped, buffer empty");
            }
            return;
        }
        if (s.step_left <= 0) return;
        s.step_left--;
    }
    push_snapshot(obj);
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

    Il2CppClass *rb = find_class("UnityEngine", "Rigidbody");
    s.rb_get_pos = reinterpret_cast<GetV3Fn>(resolve(rb, "get_position", 0, "Rigidbody.get_position"));
    s.rb_set_pos = reinterpret_cast<SetV3Fn>(resolve(rb, "set_position", 1, "Rigidbody.set_position"));
    s.rb_get_rot = reinterpret_cast<GetQFn>(resolve(rb, "get_rotation", 0, "Rigidbody.get_rotation"));
    s.rb_set_rot = reinterpret_cast<SetQFn>(resolve(rb, "set_rotation", 1, "Rigidbody.set_rotation"));
    void *gv = resolve(rb, "get_linearVelocity", 0, "Rigidbody.get_linearVelocity");
    if (!gv) gv = resolve(rb, "get_velocity", 0, "Rigidbody.get_velocity");
    void *sv = resolve(rb, "set_linearVelocity", 1, "Rigidbody.set_linearVelocity");
    if (!sv) sv = resolve(rb, "set_velocity", 1, "Rigidbody.set_velocity");
    s.rb_get_vel = reinterpret_cast<GetV3Fn>(gv);
    s.rb_set_vel = reinterpret_cast<SetV3Fn>(sv);
    s.rb_get_ang = reinterpret_cast<GetV3Fn>(resolve(rb, "get_angularVelocity", 0, "Rigidbody.get_angularVelocity"));
    s.rb_set_ang = reinterpret_cast<SetV3Fn>(resolve(rb, "set_angularVelocity", 1, "Rigidbody.set_angularVelocity"));
    s.can_rewind = s.rb_get_pos && s.rb_set_pos && s.rb_get_rot && s.rb_set_rot && s.rb_get_vel &&
                   s.rb_set_vel && s.rb_get_ang && s.rb_set_ang;
    LOGI("noomi: rewind %s", s.can_rewind ? "available" : "gated");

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
