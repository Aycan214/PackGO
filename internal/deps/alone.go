package deps

import "github.com/Aycan214/packgo/internal/inventory"

// Alone says for every dependency how many packages would leave with it, what
// Brings counts for one of them. A package leaves with a dependency if every
// way to the package goes through it, so that dependency dominates it in the
// graph of everything the project needs. All at once is much faster than one
// after the other when a repository has a thousand dependencies.
func (g *Graph) Alone(p *inventory.Project) map[*inventory.Dependency]int {
	// Node 0 is the project. Its next nodes are the dependencies, theirs the
	// packages.
	type node struct {
		dep  *inventory.Dependency
		pkg  *inventory.Package
		next []int
	}
	nodes := []node{{}}
	at := map[*inventory.Package]int{}
	of := func(pkg *inventory.Package) int {
		i, ok := at[pkg]
		if !ok {
			i = len(nodes)
			at[pkg] = i
			nodes = append(nodes, node{pkg: pkg})
		}
		return i
	}
	for _, m := range p.Manifests {
		for _, d := range m.Deps {
			if d.Package != nil {
				i := len(nodes)
				nodes = append(nodes, node{dep: d})
				nodes[0].next = append(nodes[0].next, i)
				to := of(d.Package)
				nodes[i].next = []int{to}
			}
		}
	}
	for i := 1; i < len(nodes); i++ { // grows while packages are found
		if nodes[i].pkg == nil {
			continue
		}
		for _, e := range nodes[i].pkg.Edges {
			if e.To != nil {
				to := of(e.To)
				nodes[i].next = append(nodes[i].next, to)
			}
		}
	}

	// The order in which a walk leaves the nodes, without recursion.
	place := make([]int, len(nodes)) // 0 is not seen, -1 is open
	var order []int
	type step struct{ node, next int }
	stack := []step{{}}
	place[0] = -1
	for len(stack) > 0 {
		s := &stack[len(stack)-1]
		if s.next < len(nodes[s.node].next) {
			to := nodes[s.node].next[s.next]
			s.next++
			if place[to] == 0 {
				place[to] = -1
				stack = append(stack, step{node: to})
			}
			continue
		}
		order = append(order, s.node)
		place[s.node] = len(order)
		stack = stack[:len(stack)-1]
	}

	// Cooper, Harvey and Kennedy, "A Simple, Fast Dominance Algorithm".
	above := make([]int, len(nodes)) // the closest dominator
	for i := range above {
		above[i] = -1
	}
	above[0] = 0
	before := make([][]int, len(nodes))
	for i, n := range nodes {
		for _, to := range n.next {
			before[to] = append(before[to], i)
		}
	}
	for changed := true; changed; {
		changed = false
		for k := len(order) - 2; k >= 0; k-- { // the last one is the project
			i, top := order[k], -1
			for _, b := range before[i] {
				switch {
				case above[b] < 0:
				case top < 0:
					top = b
				default:
					for b != top {
						for place[b] < place[top] {
							b = above[b]
						}
						for place[top] < place[b] {
							top = above[top]
						}
					}
				}
			}
			if above[i] != top {
				above[i], changed = top, true
			}
		}
	}

	size := make([]int, len(nodes))
	out := map[*inventory.Dependency]int{}
	for _, i := range order[:len(order)-1] { // what is below comes first
		if nodes[i].pkg != nil {
			size[i]++
		} else {
			out[nodes[i].dep] = size[i]
		}
		size[above[i]] += size[i]
	}
	return out
}
