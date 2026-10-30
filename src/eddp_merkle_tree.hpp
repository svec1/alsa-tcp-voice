#ifndef EDDP_MERKLE_TREE
#define EDDP_MERKLE_TREE

#include "eddp_base.hpp"

namespace eddp {
class merkle_tree {
public:
    merkle_tree(
        const node_info_type                                              &root_node,
        const noheap::buffer_type<node_info_type, max_known_nodes_number> &node_info_s);
};
} // namespace eddp

#endif
