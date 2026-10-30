#include <fstream>

#include "mldsa_native.hpp"
#include "xxcore_service.hpp"

extern "C" int randombytes(uint8_t *out, size_t outlen) {
    static typename eddp::noise_handshake_context::noise_context_type::random_state
        random_state;
    random_state.padding_buffer.set({reinterpret_cast<noheap::rbyte *>(out), outlen}, 0);
    random_state.pad();
    return 0;
}

using namespace boost;
using dba = stream_audio::default_base_audio;
using re  = noheap::runtime_error;

constexpr auto name_log_file    = "xxcore.log";
constexpr auto name_config_file = "xxcore.json";
constexpr auto usage_string     = "Usage: xxcore [-k generate a new local keypair]";
log_handler    handler{name_log_file};

struct xxcore_config {
    std::string_view device;
    bool             new_keypair = false;
};

// Parses cmd options
static void parse_options(xxcore_config &cfg, int argc, char *argv[]) {
    static constexpr auto throw_usage = [](auto arg, int expected_argument = 0) {
        re::buffer_type buffer;
        auto            end_it = buffer.begin();

        end_it = std::format_to_n(end_it, re::buffer_size, "{}\n", usage_string).out;
        if (expected_argument == 1)
            end_it = std::format_to_n(end_it, re::buffer_size,
                                      "Option requires an argument: {}", arg)
                         .out;
        else if (expected_argument == -1)
            end_it =
                std::format_to_n(end_it, re::buffer_size, "Invalid argument: {}", arg)
                    .out;
        else
            end_it =
                std::format_to_n(end_it, re::buffer_size, "Invalid option: {}", arg).out;

        throw re(std::move(buffer));
    };

    static constexpr auto get_argument = [](int argc, char *argv[], int &i) {
        if (std::strlen(argv[i]) > 2)
            return argv[i] + 2;
        else {
            if (argc <= i + 1)
                throw_usage(argv[i], 1);
            else if (argv[i + 1][0] == '-')
                throw_usage(argv[i + 1], -1);

            return argv[++i];
        }
    };

    for (int i = 1; i < argc; ++i) {
        if (argv[i][0] != '-')
            throw_usage(argv[i]);

        std::string_view option = argv[i];
        std::string_view current_value;

        switch (option[1]) {
            case 'h': {
                throw re(usage_string);
            }
            case 'd': {
                current_value = get_argument(argc, argv, i);
                cfg.device    = current_value;
                break;
            }
            case 'k': {
                cfg.new_keypair = true;
                break;
            }
            default:
                throw_usage(option[1]);
        }
    }
}

// Reads json file
void read_config(json_config::buffer_config_type &buffer) {
    std::ifstream config(name_config_file);
    if (!config.is_open())
        throw noheap::runtime_error("The config file does not exist.");

    config.seekg(0, std::ios_base::end);
    std::size_t size = config.tellg();

    if (size > buffer.size())
        throw noheap::runtime_error("The config file is too big.");

    config.seekg(0, std::ios_base::beg);
    config.read(buffer.data(), size);
}
// Writes json file
void write_config(const json_config::buffer_config_type &buffer) {
    std::ofstream config(name_config_file);
    if (!config.is_open())
        throw noheap::runtime_error("The config file does not exist.");

    config.write(buffer.data(), std::strlen(buffer.data()));
}

void print_cfg(const xxcore_config &cfg) {
    using essu_nc_type = essu::noise_handshake_context::noise_context_type;
    using eddp_nc_type = eddp::noise_handshake_context::noise_context_type;

    log_handler::proxy log{handler.create_proxy({"CONFIG"})};

    log.info("Sound architecture: {}", dba::arsnd_name);
    log.info("Sound device: {}", cfg.device);
    log.info("Bitrate: {} kbit/s", dba::cfg.bitrate / 1000);
    log.info("Latency: {} ms", dba::cfg.latency);
    log.info("Channels: {}", dba::cfg.channels);
    log.info("Rate: {} hz", dba::cfg.sample_rate);
    log.info("Sample size: {} bits", dba::cfg.bits_per_sample);
    log.info("ESSU Packet size: {}", essu::packet_size);
    log.info("ESSU Unit size: {}", essu::unit_size);
    log.info("ESSU Payload data size: {}", essu::payload_data_size);
    log.info("ESSU Max session number: {}", essu::max_session_number);
    log.info("ESSU Noise pattern: {}", std::string_view(essu_nc_type::get_name_id()));
    log.info("EDDP Packet size: {}", eddp::packet_size);
    log.info("EDDP Payload data size: {}", eddp::payload_data_size);
    log.info("EDDP Noise pattern: {}", std::string_view(eddp_nc_type::get_name_id()));
    log.info("MLDSA type: {}",
             mldsa_native::mldsa_native_wrapper<noheap::buffer_bytes_type<1>{}>::type);
}

int main(int argc, char *argv[]) {
    xxcore_config                   cfg = {.device = dba::default_device_playback};
    json_config                     config(handler);
    json_config::buffer_config_type buffer_config{};
    try {
        parse_options(cfg, argc, argv);
        read_config(buffer_config);
        config.set_buffer_config(buffer_config);

        dba::device_playback = cfg.device;
        dba::device_capture  = cfg.device;

        print_cfg(cfg);

        xxcore_service(handler, config.get_config()).run();

        config.get_buffer_config(buffer_config);
        write_config(buffer_config);

    } catch (const noheap::runtime_error &excp) {
        handler.exit("{}", excp.what());
    } catch (const std::exception &excp) {
        handler.abort("Program panic: {}", excp.what());
    }

    return 0;
}
