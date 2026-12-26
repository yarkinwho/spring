#include "subcommand.hpp"

enum class pq_family { mldsa, falcon };

struct pq_options {
   unsigned    size = 0;
   bool        b64 = false;
   std::string key_file;
   std::string chain_id;
   std::string account;
};

class pq_actions : public sub_command<pq_options> {
public:
   explicit pq_actions(pq_family family) : family(family) {}
   void setup(CLI::App& app) override;

protected:
   int create_key();
   int create_pop();

private:
   pq_family family;
};
