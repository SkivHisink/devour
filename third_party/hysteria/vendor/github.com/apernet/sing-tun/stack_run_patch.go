package tun

type StackRunner interface {
	Stack
	Run() error
}

var _ StackRunner = (*System)(nil)

func (s *System) Run() error {
	// Start launches its own reader. Run owns the synchronous reader instead.
	err := s.start()
	defer s.Close()
	if err != nil {
		return err
	}
	return s.tunLoop()
}
