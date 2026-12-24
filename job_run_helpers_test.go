//go:build !cli

package main

// The job runners without their row count, for tests that only ask whether
// the run failed.

func runCronJob(app *App, j CronJob, data map[string]any) error {
	_, err := runCron(app, j, data)
	return err
}

func executeCronJob(app *App, cronID string, data map[string]any) error {
	_, err := runQueuedCron(app, cronID, data)
	return err
}

func executeFlowJob(app *App, flowName string, data map[string]any) error {
	_, err := runFlowJob(app, flowName, data)
	return err
}
