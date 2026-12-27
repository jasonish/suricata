#include "suricata-rust.h"

int main(int argc, char **argv)
{
    return sc_run_v1(argc, (const char *const *)argv);
}
