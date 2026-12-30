// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.
//
// Local generate matching: SafeTensors architectures this tree will attempt
// with BTX_MODEL_GENERATE, GGUF with BTX_LLAMA_CLI, and allowlisted EXL3
// with BTX_EXL3_CLI. No remote endpoints, no trust_remote_code, no spend.
// execution_profile is identity, not a PASS. EXL3 is never sent to llama.cpp.

#include <modelnet/generate.h>

#include <modelnet/admission_routes.h>
#include <modelnet/qualification.h>
#include <util/fs.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <string>
#include <string_view>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace modelnet {
namespace {

std::string LowerCopy(std::string s)
{
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

bool EndsWithLower(const std::string& name, const char* suf)
{
    const std::string n = LowerCopy(name);
    const std::string s = suf;
    return n.size() >= s.size() && n.compare(n.size() - s.size(), s.size(), s) == 0;
}

bool IsExecutableFile(const fs::path& p)
{
    if (!fs::exists(p) || !fs::is_regular_file(p)) return false;
#ifdef _WIN32
    // The local runners require fork/exec, which is unsupported on Windows.
    // Existence or CRT read/write attributes cannot qualify execution.
    return false;
#else
    return ::access(fs::PathToString(p).c_str(), X_OK) == 0;
#endif
}

const char* kStArch[] = {
    "LlamaForCausalLM",
    "MistralForCausalLM",
    "MixtralForCausalLM",
    "Qwen2ForCausalLM",
    "Qwen2MoeForCausalLM",
    "Qwen3ForCausalLM",
    "GemmaForCausalLM",
    "Gemma2ForCausalLM",
    "Gemma3ForCausalLM",
    "PhiForCausalLM",
    "Phi3ForCausalLM",
    "GPT2LMHeadModel",
    "GPTNeoForCausalLM",
    "GPTNeoXForCausalLM",
    "BloomForCausalLM",
    "MptForCausalLM",
    "OlmoForCausalLM",
    "Olmo2ForCausalLM",
    "GraniteForCausalLM",
    "GraniteMoeForCausalLM",
    "GraniteMoeHybridForCausalLM",
    "CohereForCausalLM",
    "StableLmForCausalLM",
    "FalconForCausalLM",
    "MambaForCausalLM",
    "FalconMambaForCausalLM",
};

std::string FirstArchitecture(const UniValue& cfg)
{
    if (!cfg.isObject()) return {};
    // auto_map is custom code on its own. An architectures[] entry must not hide it.
    if (cfg.exists("auto_map")) return "custom_auto_map";
    if (cfg.exists("architectures") && cfg["architectures"].isArray() &&
        cfg["architectures"].size() > 0 && cfg["architectures"][0].isStr()) {
        return cfg["architectures"][0].get_str();
    }
    return {};
}

std::string ArchitectureRejectReason(const std::string& architecture)
{
    if (architecture.empty()) return "missing_architecture";
    if (LowerCopy(architecture) == "custom_auto_map") return "custom_code";
    return "unknown_architecture";
}

//! llama.cpp opens a split model from its first shard only, and a directory
//! lists its files in any order. generate_local.py has the same rule.
void SelectFirstGgufShard(ArtifactGenerateView& v)
{
    static constexpr std::string_view PATTERN{"-ddddd-of-ddddd.gguf"};
    const fs::path path = fs::PathFromString(v.weights_path);
    std::string name = fs::PathToString(path.filename());
    if (name.size() <= PATTERN.size()) return;
    const size_t start = name.size() - PATTERN.size();
    for (size_t i = 0; i < PATTERN.size(); ++i) {
        const char c = name[start + i];
        if (PATTERN[i] == 'd' ? !IsDigit(c) : c != PATTERN[i]) return;
    }
    name.replace(start + 1, 5, "00001");
    const fs::path first = path.parent_path() / fs::PathFromString(name);
    std::error_code ec;
    if (fs::is_regular_file(first, ec)) v.weights_path = fs::PathToString(first);
}

void WalkCheckout(const fs::path& dir, int depth, ArtifactGenerateView& v)
{
    if (depth > 4) return;
    std::error_code ec;
    fs::directory_iterator it(dir, ec);
    if (ec) return;
    const fs::directory_iterator end;
    for (; it != end; it.increment(ec)) {
        if (ec) break;
        const fs::path p = it->path();
        const std::string name = fs::PathToString(p.filename());
        if (it->is_directory(ec) && !ec) {
            WalkCheckout(p, depth + 1, v);
            continue;
        }
        if (!it->is_regular_file(ec) || ec) continue;
        if (EndsWithLower(name, ".pt") || EndsWithLower(name, ".pth") ||
            EndsWithLower(name, ".pkl") || EndsWithLower(name, ".pickle") ||
            EndsWithLower(name, ".so")) {
            v.pickle_or_executable = true;
            v.format = GenerateFormat::Unsafe;
            return;
        }
        if (EndsWithLower(name, ".gguf") && v.format != GenerateFormat::Unsafe) {
            const bool replace = v.weights_path.empty() || v.format != GenerateFormat::Gguf;
            v.format = GenerateFormat::Gguf;
            if (replace) v.weights_path = fs::PathToString(p);
        }
        const bool weight_container = EndsWithLower(name, ".safetensors") || EndsWithLower(name, ".exl3");
        if (weight_container && v.format != GenerateFormat::Unsafe &&
            v.format != GenerateFormat::Gguf) {
            const std::string path = fs::PathToString(p);
            QualReport report;
            const QualResult qr = QualifyFile(path, report);
            if (EndsWithLower(name, ".exl3") && qr == QualResult::REJECTED_UNSAFE_FORMAT) {
                v.pickle_or_executable = true;
                v.format = GenerateFormat::Unsafe;
                return;
            }
            if (qr == QualResult::STRUCTURE_VERIFIED && report.exl3) {
                v.format = GenerateFormat::Exl3;
            } else if (v.format != GenerateFormat::Exl3 && EndsWithLower(name, ".safetensors")) {
                v.format = GenerateFormat::SafeTensors;
            }
            if (v.weights_path.empty() && v.format != GenerateFormat::None) {
                v.weights_path = path;
            }
        }
        const std::string lower_name = LowerCopy(name);
        if (lower_name == "quantization_config.json" && FileDeclaresExl3(fs::PathToString(p))) {
            v.exl3_declared = true;
        }
        if (lower_name == "config.json") {
            std::ifstream in(p);
            std::string body((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            if (body.size() <= 64 * 1024 && JsonDeclaresExl3(body)) v.exl3_declared = true;
            UniValue cfg;
            if (body.size() <= 64 * 1024 && cfg.read(body) && cfg.isObject()) {
                const std::string arch = FirstArchitecture(cfg);
                // A later or sibling config.json cannot hide auto_map, and an
                // earlier architectures[] value cannot either.
                if (arch == "custom_auto_map" || v.architecture.empty()) {
                    v.architecture = arch;
                    v.config_path = fs::PathToString(p);
                }
            }
        }
    }
}

bool GenerateRouteAllows(const std::string& model_id, std::string& reason)
{
    std::string admission;
    if (RouteMayGenerate(model_id, true, admission)) return true;
    reason = admission.empty() ? std::string("BTX035_ADMISSION_DENIED") : admission;
    return false;
}

} // namespace

bool SafeTensorsArchitectureIsHostCompatible(const std::string& architecture)
{
    if (architecture.empty()) return false;
    if (LowerCopy(architecture) == "custom_auto_map") return false;
    for (const char* a : kStArch) {
        if (architecture == a) return true;
    }
    return false;
}

HostGenerateProfile ProbeHostGenerateProfile()
{
    HostGenerateProfile p;
    if (const char* e = std::getenv("BTX_LLAMA_CLI")) {
        const fs::path path = fs::PathFromString(e);
        if (IsExecutableFile(path)) {
            p.llama_cli = true;
            p.llama_cli_path = e;
        }
    }
    if (const char* e = std::getenv("BTX_MODEL_GENERATE")) {
        const fs::path path = fs::PathFromString(e);
        if (IsExecutableFile(path)) {
            p.generate_adapter = true;
            p.generate_adapter_path = e;
        }
    }
    if (const char* e = std::getenv("BTX_MODEL_CUDA_LOADER")) {
        const fs::path path = fs::PathFromString(e);
        if (IsExecutableFile(path)) {
            p.cuda_loader = true;
            p.cuda_loader_path = e;
        }
    }
    if (const char* e = std::getenv("BTX_EXL3_CLI")) {
        const fs::path path = fs::PathFromString(e);
        if (IsExecutableFile(path)) {
            p.exl3_cli = true;
            p.exl3_cli_path = e;
        }
    }
    return p;
}

UniValue HostGenerateProfileJson(const HostGenerateProfile& p)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("schema_version", 2);
    o.pushKV("llama_cli", p.llama_cli);
    o.pushKV("generate_adapter", p.generate_adapter);
    o.pushKV("cuda_loader", p.cuda_loader);
    o.pushKV("exl3_cli", p.exl3_cli);
    UniValue formats(UniValue::VARR);
    if (p.generate_adapter) formats.push_back("safetensors");
    if (p.llama_cli || p.generate_adapter) formats.push_back("gguf");
    if (p.exl3_cli) formats.push_back("exl3");
    o.pushKV("formats", formats);
    UniValue backends(UniValue::VARR);
    if (p.generate_adapter) backends.push_back("BTX_MODEL_GENERATE");
    if (p.llama_cli) backends.push_back("llama.cpp");
    if (p.exl3_cli) backends.push_back("BTX_EXL3_CLI");
    if (p.cuda_loader) backends.push_back("safetensors-cuda-smoke");
    o.pushKV("backends", backends);
    o.pushKV("can_generate", p.generate_adapter || p.llama_cli || p.exl3_cli);
    o.pushKV("cuda_smoke_is_not_generate", true);
    o.pushKV("trust_remote_code", false);
    o.pushKV("remote_inference", false);
    o.pushKV("automatic_spend_atoms", 0);
    o.pushKV("execution_profile_unqualified", 0);
    o.pushKV("note",
             "Local generate only for host-compatible GGUF (BTX_LLAMA_CLI), "
             "allowlisted SafeTensors architectures (BTX_MODEL_GENERATE), or "
             "allowlisted EXL3 architectures (BTX_EXL3_CLI). EXL3 is not sent to llama.cpp. "
             "CUDA --hold --smoke is not a generate. Granite hybrid is not GGUF.");
    return o;
}

ArtifactGenerateView InspectCheckoutForGenerate(const fs::path& checkout)
{
    ArtifactGenerateView v;
    if (!fs::exists(checkout)) return v;
    if (fs::is_regular_file(checkout)) {
        const std::string name = fs::PathToString(checkout.filename());
        if (EndsWithLower(name, ".gguf")) {
            v.format = GenerateFormat::Gguf;
            v.weights_path = fs::PathToString(checkout);
        } else if (EndsWithLower(name, ".exl3") || EndsWithLower(name, ".safetensors")) {
            v.weights_path = fs::PathToString(checkout);
            QualReport report;
            const QualResult qr = QualifyFile(v.weights_path, report);
            if (EndsWithLower(name, ".exl3") && qr == QualResult::REJECTED_UNSAFE_FORMAT) {
                v.format = GenerateFormat::Unsafe;
                v.pickle_or_executable = true;
            } else if (qr == QualResult::STRUCTURE_VERIFIED && report.exl3) {
                v.format = GenerateFormat::Exl3;
            } else if (EndsWithLower(name, ".safetensors")) {
                v.format = GenerateFormat::SafeTensors;
            } else {
                v.format = GenerateFormat::None;
                v.weights_path.clear();
            }
        } else if (EndsWithLower(name, ".pt") || EndsWithLower(name, ".pkl")) {
            v.format = GenerateFormat::Unsafe;
            v.pickle_or_executable = true;
        }
        return v;
    }
    WalkCheckout(checkout, 0, v);
    if (v.format == GenerateFormat::Gguf) SelectFirstGgufShard(v);
    if (v.exl3_declared && v.format == GenerateFormat::SafeTensors) {
        v.format = GenerateFormat::Exl3;
    }
    return v;
}

bool ArtifactCompatibleWithHost(const ArtifactGenerateView& art,
                                const HostGenerateProfile& host,
                                std::string& reason)
{
    if (!GenerateRouteAllows(art.weights_path, reason)) return false;
    if (art.pickle_or_executable || art.format == GenerateFormat::Unsafe) {
        reason = "unsafe_format";
        return false;
    }
    if (art.format == GenerateFormat::None) {
        reason = "no_weights";
        return false;
    }
    if (art.format == GenerateFormat::Gguf) {
        if (host.llama_cli || host.generate_adapter) return true;
        reason = "no_gguf_backend";
        return false;
    }
    if (art.format == GenerateFormat::Exl3) {
        if (!SafeTensorsArchitectureIsHostCompatible(art.architecture)) {
            reason = ArchitectureRejectReason(art.architecture);
            return false;
        }
        if (!host.exl3_cli) {
            reason = "no_exl3_backend";
            return false;
        }
        return true;
    }
    if (!SafeTensorsArchitectureIsHostCompatible(art.architecture)) {
        reason = ArchitectureRejectReason(art.architecture);
        return false;
    }
    if (!host.generate_adapter) {
        reason = "no_generate_adapter";
        return false;
    }
    return true;
}

std::string PickGenerateAdapter(const ArtifactGenerateView& art, const HostGenerateProfile& host)
{
    std::string denied;
    if (!GenerateRouteAllows(art.weights_path, denied)) return {};
    if (art.format == GenerateFormat::Exl3) {
        return host.exl3_cli ? host.exl3_cli_path : std::string{};
    }
    if (host.generate_adapter) return host.generate_adapter_path;
    return {};
}

} // namespace modelnet
