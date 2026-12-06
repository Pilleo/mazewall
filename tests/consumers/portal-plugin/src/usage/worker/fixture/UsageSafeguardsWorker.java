package fixture;

public final class UsageSafeguardsWorker implements UsageSafeguards {
    private static int constructions;
    private int calls;

    public UsageSafeguardsWorker() {
        constructions++;
    }

    @Override
    public Observation observe(Context context) {
        return new Observation(ProcessHandle.current().pid(), context.correlation(), context.authorized(),
            context.input(), Markers.process, Markers.THREAD.get(), ++calls, constructions);
    }
}
