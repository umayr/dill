package dag

import (
	"fmt"
	"sort"

	"github.com/umayr/dill/internal/config"
	"github.com/umayr/dill/internal/orchestrator"
)

// RemovalOrder orders an existing selection. It never discovers targets or
// authorizes deletion. A nil order preserves label-only and edgeless cleanup.
type RemovalOrder struct {
	rank          map[string]int
	prerequisites map[string][]string
	retained      map[string]bool
}

func NewRemovalOrder(cfg *config.DillConfig, stack string) (*RemovalOrder, error) {
	if cfg == nil {
		return nil, nil
	}
	services, err := config.DependencyOrder(cfg.Services)
	if err != nil {
		return nil, err
	}
	order := &RemovalOrder{map[string]int{}, map[string][]string{}, map[string]bool{}}
	for i, service := range services {
		svc := cfg.Services[service]
		name := svc.EffectiveContainerName(stack, service)
		order.rank[name] = i + 1
		for _, dep := range svc.DependsOn {
			order.prerequisites[name] = append(order.prerequisites[name], cfg.Services[dep].EffectiveContainerName(stack, dep))
		}
	}
	if len(order.prerequisites) == 0 {
		return nil, nil
	}
	return order, nil
}

// Unknown inventory names have no declared edges. Keep their relative order.
func (o *RemovalOrder) SortNames(names []string) {
	if o != nil {
		sort.SliceStable(names, func(i, j int) bool { return o.rank[names[i]] > o.rank[names[j]] })
	}
}

func (o *RemovalOrder) SortResources(resources []orchestrator.OwnedResource) {
	if o != nil {
		sort.SliceStable(resources, func(i, j int) bool { return o.rank[resources[i].Name] > o.rank[resources[j].Name] })
	}
}

// KeepPrerequisites protects even transitive prerequisites after a failed
// capture, stop or removal. Independent branches can still be cleaned up.
func (o *RemovalOrder) KeepPrerequisites(name string) {
	if o == nil {
		return
	}
	for _, dep := range o.prerequisites[name] {
		if !o.retained[dep] {
			o.retained[dep] = true
			o.KeepPrerequisites(dep)
		}
	}
}

func (o *RemovalOrder) Check(name string) error {
	if o != nil && o.retained[name] {
		return fmt.Errorf("retaining prerequisite %q: dependent cleanup did not complete", name)
	}
	return nil
}
